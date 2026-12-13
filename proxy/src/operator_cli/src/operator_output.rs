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

pub fn field(label: &str, value: &Value) {
    if !value.is_null() {
        println!("{label}: {}", text(value));
    }
}

/// Selected structured evidence, with values preserved as readable fields.
/// Callers choose the evidence relevant to their command before rendering it.
pub fn evidence(value: &Value, indent: usize) {
    let prefix = " ".repeat(indent);
    match value {
        Value::Object(fields) => {
            for (key, value) in fields {
                let key =
                    safeyolo_audit_log::sanitize_with_limit(&key.replace('_', " "), usize::MAX);
                if value.is_object() || value.is_array() {
                    println!("{prefix}{key}:");
                    evidence(value, indent + 2);
                } else {
                    println!("{prefix}{key}: {}", text(value));
                }
            }
        }
        Value::Array(values) if values.is_empty() => println!("{prefix}none"),
        Value::Array(values) => {
            for value in values {
                evidence(value, indent);
            }
        }
        _ => println!("{prefix}{}", text(value)),
    }
}

pub fn table(headers: &[&str], rows: &[Vec<String>]) {
    let mut size = std::mem::MaybeUninit::<libc::winsize>::zeroed();
    let columns =
        if unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, size.as_mut_ptr()) } == 0 {
            usize::from(unsafe { size.assume_init() }.ws_col).max(1)
        } else {
            100
        };
    print!("{}", table_text(headers, rows, columns));
}

fn table_text(headers: &[&str], rows: &[Vec<String>], columns: usize) -> String {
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
            .map(|(index, cell)| {
                let chars = cell.chars().collect::<Vec<_>>();
                if chars.is_empty() {
                    vec![String::new()]
                } else {
                    chars
                        .chunks(widths[index].max(1))
                        .map(|part| part.iter().collect::<String>())
                        .collect::<Vec<_>>()
                }
            })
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

/// Named columns keep internal records out of ordinary output. Callers select
/// the fields appropriate to their operation; full records stay in JSON mode.
pub fn rows(items: &[Value], columns: &[(&str, &str)]) {
    let rows: Vec<_> = items
        .iter()
        .map(|item| {
            columns
                .iter()
                .map(|(_, key)| {
                    text(if key.starts_with('/') {
                        item.pointer(key).unwrap_or(&Value::Null)
                    } else {
                        &item[*key]
                    })
                })
                .collect()
        })
        .collect();
    table(
        &columns.iter().map(|(label, _)| *label).collect::<Vec<_>>(),
        &rows,
    );
}

pub fn policy(value: &Value, defaults: &Value) -> Result<(), Error> {
    if json_requested() {
        return json(value);
    }
    let source = value.get("effective").or_else(|| value.get("saved"));
    if let Some(policy) = source {
        let selected = value["policy_file"]
            .as_str()
            .or(value["sources"]["policy"].as_str())
            .unwrap_or("unavailable");
        let active = if value["saved_matches_active"] == true {
            "same revision in the running proxy"
        } else if value["status"] == "saved_differs" {
            "running proxy has a different revision"
        } else {
            "unavailable"
        };
        println!(
            "{}",
            crate::cli_spec::template(
                "policy",
                "show",
                &[
                    ("path", &path(std::path::Path::new(selected))),
                    ("active", active)
                ]
            )
        );
        if policy["hosts"]["*"]["egress"] == "allow" {
            println!(
                "{}",
                crate::cli_spec::template("policy", "network_default", &[])
            );
        } else {
            field("Default network rule", &policy["hosts"]["*"]["egress"]);
        }
        if policy["hosts"]["*"]["unknown_creds"] == "prompt" {
            println!(
                "{}",
                crate::cli_spec::template("policy", "credentials_default", &[])
            );
        } else {
            field(
                "Unknown credentials",
                &policy["hosts"]["*"]["unknown_creds"],
            );
        }
        for control in ["network", "credentials"] {
            if policy["controls"][control]["enabled"] == false
                || policy["controls"][control]["action"]
                    .as_str()
                    .is_some_and(|action| action != "block")
            {
                println!("{} control:", control);
                evidence(&policy["controls"][control], 2);
            }
        }
        if let Some(hosts) = policy["hosts"].as_object() {
            let rows = hosts
                .iter()
                .filter(|(host, rule)| defaults["hosts"][*host] != **rule)
                .map(|(host, rule)| {
                    let setting = |key| rule.get(key).map(text).unwrap_or_else(|| "not set".into());
                    vec![
                        text(&Value::String(host.clone())),
                        setting("egress"),
                        rule["allow"]
                            .as_array()
                            .map(|values| values.iter().map(text).collect::<Vec<_>>().join(", "))
                            .unwrap_or_else(|| "not set".into()),
                        setting("unknown_creds"),
                        setting("rate"),
                    ]
                })
                .collect::<Vec<_>>();
            if !rows.is_empty() {
                table(
                    &[
                        "HOST",
                        "EGRESS",
                        "CREDENTIALS ALLOWED",
                        "UNKNOWN CREDENTIALS",
                        "RATE",
                    ],
                    &rows,
                );
            }
        }
        for section in ["lists", "agents", "host_catalogues"] {
            if policy[section]
                .as_object()
                .is_some_and(|items| !items.is_empty())
            {
                println!("{}:", section.replace('_', " "));
                evidence(&policy[section], 2);
            }
        }
    } else {
        for (label, key) in [
            ("Policy", "policy_file"),
            ("Status", "status"),
            ("Recovery", "repair"),
            ("Decision", "decision"),
            ("Reason", "reason"),
        ] {
            field(label, &value[key]);
        }
        if !value["result"].is_null() {
            field("Decision", &value["result"]["decision"]);
            field("Reason", &value["result"]["reason"]);
        }
    }
    Ok(())
}

pub fn coord(value: &Value) -> Result<(), Error> {
    if json_requested() {
        return json(value);
    }
    if value["broker_authentication"].is_string() {
        for (label, key) in [
            ("Instance", "/instance_id"),
            ("Home", "/home"),
            ("Expected owner", "/expected_owner"),
            ("Configured endpoint", "/configured/url"),
            (
                "Configured broker listen address",
                "/configured/broker/listen",
            ),
            (
                "Configured broker server name",
                "/configured/broker/local_server_name",
            ),
            ("Configured broker protection", "/configured/broker/mode"),
            ("Active endpoint", "/active_endpoint/url"),
            ("Saved configuration valid", "/configured/valid"),
            ("Saved configuration active", "/configuration_active"),
            ("Transport verified", "/protection/verified"),
            ("Broker authentication", "/broker_authentication"),
            ("Connection failure", "/connection_failure"),
            ("Owner reachable", "/owner/reachable"),
            ("Owner identity verified", "/owner/identity_verified"),
            ("Owner permitted probe", "/owner/permitted"),
            ("Owner response status", "/owner/status"),
            ("Operation permission", "/operation_permission"),
            ("Notification stream", "/notifications/stream"),
            ("Notification JetStream", "/notifications/jetstream"),
            (
                "Retained notification delivery",
                "/notifications/retained_delivery",
            ),
            ("Configuration detail", "/configured/reason"),
            ("Transport detail", "/protection/reason"),
            ("Owner detail", "/owner/reason"),
            ("Notification detail", "/notifications/reason"),
            ("Next action", "/recovery"),
            ("Configuration recovery", "/configured/recovery"),
            ("Owner recovery", "/owner/recovery"),
            ("Notification recovery", "/notifications/recovery"),
        ] {
            if let Some(detail) = value.pointer(key) {
                field(label, detail);
            }
        }
        if value["configured"]["valid"] == true && value["configured"]["broker"].is_null() {
            println!("Configured broker: default");
        }
        if value["active_endpoint"].is_null() {
            println!("Active endpoint: unavailable");
        }
        // Local checks and early exits report these as scalar states.
        if value["owner"].is_string() {
            field("Owner", &value["owner"]);
        }
        if value["notifications"].is_string() {
            field("Notifications", &value["notifications"]);
        }
        return Ok(());
    }
    if value["record_action"].is_string() || value["schema"] == "safeyolo.record-export/v1" {
        return record_output(value);
    }
    if value["schema_version"] == 1 && value["events"].is_array() && value["work_id"].is_string() {
        return work_timeline(value);
    }
    if let Some(created) = value["created"].as_bool()
        && value["room_name"].is_string()
    {
        println!(
            "{}",
            crate::cli_spec::template(
                "coord",
                if created { "created" } else { "exists" },
                &[("room", &text(&value["room_name"]))]
            )
        );
        return Ok(());
    }
    if let Some(advertised) = value["advertised"].as_bool() {
        println!(
            "{} advertisement {}.",
            text(&value["kind"]),
            if advertised { "saved" } else { "removed" }
        );
        for (label, key) in [
            ("Room", "room_id"),
            ("Agent", "agent_id"),
            ("Provider", "provider"),
            ("Label", "label"),
            ("Operation", "operation_id"),
            ("Changed at", "changed_at"),
        ] {
            field(label, &value[key]);
        }
    } else if let Some(permissions) = value["permissions"].as_array() {
        let names = ["receive", "send", "page_operator"]
            .into_iter()
            .filter(|name| permissions.iter().any(|value| value == *name))
            .collect::<Vec<_>>()
            .join(", ");
        println!(
            "{}",
            crate::cli_spec::template(
                "coord",
                if value["revoked"] == true {
                    "revoked"
                } else if value["changed"] == false {
                    "unchanged"
                } else {
                    "granted"
                },
                &[
                    (
                        "room",
                        &text(value.get("room_name").unwrap_or(&value["room_id"]))
                    ),
                    (
                        "agent",
                        &text(value.get("agent").unwrap_or(&value["agent_id"]))
                    ),
                    ("permissions", &names)
                ]
            )
        );
        return Ok(());
    } else if let Some(items) = value["items"].as_array() {
        if value["work_id"].is_string() && value.get("target_generation").is_some() {
            field("Current output generation", &value["target_generation"]);
        }
        if items.is_empty() {
            println!("No records in this selection.");
        } else if value.get("next_after_version").is_some() {
            rows(
                items,
                &[
                    ("VERSION", "work_version"),
                    ("OUTPUT GENERATION", "target_generation"),
                    ("CANDIDATE", "target_ref"),
                    ("EXECUTION", "/output/execution_outcome"),
                    ("SUMMARY", "/output/summary"),
                ],
            );
        } else if items[0]["attestation"].is_object() {
            rows(
                items,
                &[
                    ("ATTESTATION", "/attestation/attestation_id"),
                    ("KIND", "/attestation/kind"),
                    ("VERDICT", "/attestation/verdict"),
                    ("OUTPUT GENERATION", "/attestation/target_generation"),
                    ("CURRENT OUTPUT", "current"),
                    ("SUMMARY", "/attestation/summary"),
                ],
            );
        } else if value["work_id"].is_string() && items[0].get("work_id").is_some() {
            rows(
                items,
                &[
                    ("REVIEW WORK", "work_id"),
                    ("TITLE", "title"),
                    ("VERSION", "version"),
                    ("KIND", "/review_status/kind"),
                    ("REVIEW STATE", "/review_status/state"),
                    ("CURRENT SUBJECT", "/review_status/subject_current"),
                ],
            );
        } else if items[0].get("work_id").is_some() {
            rows(
                items,
                &[
                    ("WORK", "work_id"),
                    ("TITLE", "title"),
                    ("EXECUTION", "state"),
                    ("ACCEPTANCE", "/acceptance_status/state"),
                ],
            );
        } else {
            rows(
                items,
                &[
                    ("SIGNAL", "signal_id"),
                    ("KIND", "kind"),
                    ("STATE", "state"),
                    ("SUMMARY", "summary"),
                ],
            );
        }
        field("Next page (--after-version)", &value["next_after_version"]);
        field("Next page (--after)", &value["next_after"]);
    } else if let Some(peers) = value["peers"].as_array() {
        if peers.is_empty() {
            println!("No federation peers configured.");
        } else {
            rows(
                peers,
                &[
                    ("INSTANCE", "instance_id"),
                    ("TRUST EPOCH", "epoch"),
                    ("TRUSTED", "trusted"),
                ],
            );
        }
    } else if let Some(rooms) = value["rooms"].as_array() {
        if rooms.is_empty() {
            println!("No rooms configured. Create one: safeyolo coord room create NAME");
        } else {
            rows(rooms, &[("ROOM", "room_name"), ("MEMBERS", "members")]);
        }
    } else if let Some(messages) = value["messages"].as_array() {
        for message in messages {
            println!(
                "{}  {}: {}",
                text(&message["sequence"]),
                text(&message["sender_agent_name"]),
                text(&message["body"])
            );
        }
        if messages.is_empty() {
            println!("No retained messages in this range.");
        }
    } else {
        let selected = value
            .get("work")
            .or(value.get("signal"))
            .or(value.get("envelope"))
            .unwrap_or(value);
        let state_label = if selected.get("signal_id").is_some() {
            "Recorded state"
        } else {
            "State"
        };
        for (label, key) in [
            ("Room", "room_name"),
            ("Home", "home"),
            ("Instance", "instance_id"),
            ("Trust epoch", "epoch"),
            ("Trusted", "trusted"),
            ("Trust changed", "trust_changed"),
            ("Revoked memberships", "revoked_memberships"),
            ("Created", "created"),
            ("Removed", "removed"),
            ("Activation", "activation"),
            ("Authority", "authority"),
            (state_label, "state"),
            ("Status", "status"),
            ("Work", "work_id"),
            ("Title", "title"),
            ("Signal", "signal_id"),
            ("Kind", "kind"),
            ("Summary", "summary"),
            ("Version", "version"),
            ("Revision", "revision"),
            ("Generation", "claim_generation"),
            ("Candidate", "target_ref"),
            ("Sequence", "sequence"),
            ("Operation", "operation_id"),
            ("Agent", "agent"),
            ("Next action", "next_action"),
            ("Error", "error"),
        ] {
            field(label, &selected[key]);
        }
        if selected.get("claim_agent_id").is_some() {
            if selected["assignee"].is_null() {
                println!("Assignee: unassigned");
            } else {
                field("Assignee", &selected["assignee"]["id"]);
            }
            if selected["claim_agent_id"].is_null() {
                println!("Claim holder: none");
            } else {
                field("Claim holder", &selected["claim_agent_id"]);
            }
            if selected["claim_expires_at"].is_number() {
                println!(
                    "Claim expires: {}",
                    timeline_time(&selected["claim_expires_at"])
                );
            } else if selected["claim_agent_id"].is_string() {
                println!("Claim expires: never");
            }
            field("Output generation", &selected["target_generation"]);
            if selected["output"].is_null() {
                println!("Output: none");
            } else {
                field("Output execution", &selected["output"]["execution_outcome"]);
                field("Output summary", &selected["output"]["summary"]);
            }
        }
        field("Output acceptance", &selected["acceptance_status"]["state"]);
        if let Some(evaluation) = selected.get("evaluation").filter(|v| v.is_object()) {
            field("Criteria accounted for", &evaluation["accounted"]);
            field("Delivery rules satisfied", &evaluation["eligible"]);
            field("Present applicability", &evaluation["applicability"]);
            field(
                "Source update coverage",
                &evaluation["source_update_coverage"],
            );
            if let Some(rows) = evaluation["criteria"].as_array() {
                for row in rows {
                    field("Criterion", &row["id"]);
                    field("Domain outcome", &row["disposition"]);
                    field("Rationale", &row["rationale"]);
                }
            }
            if let Some(findings) = evaluation["findings"].as_array() {
                for finding in findings {
                    field("Unresolved finding", &finding["code"]);
                    field("Detail", &finding["detail"]);
                }
            }
            if let Some(premises) = evaluation["premises"].as_array() {
                for premise in premises.iter().filter(|p| p["material"] == true) {
                    field("Material premise", &premise["text_excerpt"]);
                    field("Premise basis", &premise["basis_kind"]);
                    field("Consequences", &premise["consequences_excerpt"]);
                    field(
                        "Resolution condition",
                        &premise["resolution_condition_excerpt"],
                    );
                }
            }
        } else if selected.get("evaluation").is_some() {
            println!("Criterion evaluation: no supported criterion profile selected");
        }
        field("Report author", &selected["author"]["id"]);
        field("Observation basis", &selected["basis"]);
        field(
            "Acceptance evidence",
            &selected["acceptance_status"]["reason"],
        );
        if let Some(obligations) = selected["acceptance_status"]["obligations"].as_array() {
            for obligation in obligations
                .iter()
                .filter(|o| o["kind"] == "automatic_check" && o["status"] != "satisfied")
            {
                field("Required check", &obligation["binding"]);
                field("Unmet requirement", &obligation["detail"]);
                field("Next action", &obligation["recovery"]);
            }
        }
        if let Some(markdown) = selected["markdown"].as_str() {
            println!(
                "{}",
                safeyolo_audit_log::sanitize_with_limit(markdown, 4000)
            );
        }
        for key in ["client_port", "monitor_port", "availability"] {
            field(key, &value[key]);
        }
        if value["state"] == "running" {
            println!("Managed NATS is running; role readiness is separate.");
        }
        println!("Use --json for full receipts, permissions and evidence.");
    }
    Ok(())
}

fn record_output(value: &Value) -> Result<(), Error> {
    field("Room", &value["room_name"]);
    field("Custody namespace", &value["room_id"]);
    field("Operation", &value["operation_id"]);
    if let Some(items) = value["items"].as_array() {
        if items.is_empty() {
            println!("No records in this authorized snapshot.");
        }
        for item in items {
            if item.get("source").is_some() {
                field("Source", &item["source"]);
                field("Relation", &item["relation"]);
                field("Target", &item["target"]);
            } else {
                field("Reference", item.get("reference").unwrap_or(item));
            }
        }
        field("Next page (--after)", &value["next_after"]);
        field("Enumeration complete", &value["enumeration_complete"]);
        field(
            "Reference index complete",
            &value["reference_index_complete"],
        );
        field(
            "Dependencies resolved in this view",
            &value["resolution_complete"],
        );
    } else if let Some(receipt) = value.get("receipt") {
        println!("Retained record acquisition.");
        for (label, key) in [
            ("Receipt", "receipt_id"),
            ("Owner", "owner"),
            ("Set", "set"),
            ("Submitting principal", "submitter"),
            ("Collector", "collector"),
            ("Original operation", "operation_id"),
        ] {
            field(label, &receipt[key]);
        }
        if value["publication"] == "unpublished" {
            println!("Retained independently of Work publication and completion.");
        }
    } else if let Some(receipts) = value["receipts"].as_array() {
        println!(
            "Imported {} record sets. Source receipts retain reported attribution.",
            receipts.len()
        );
        field("Source closure complete", &value["source_complete"]);
        println!("No Work claim, review or acceptance was created.");
    } else if value.get("record_set_base64").is_some() {
        field("Owner", &value["owner"]);
        field("Set", &value["set"]);
        field(
            "Reference index complete",
            &value["reference_index_complete"],
        );
        println!("Use --json for the exact base64 record-set bytes.");
    } else if value.get("record").is_some() {
        field("Reference", &value["reference"]);
        field(
            "Reference index complete",
            &value["reference_index_complete"],
        );
        field("Record", &value["record"]);
    } else if value["schema"] == "safeyolo.record-export/v1" {
        println!(
            "Exported {} exact record sets.",
            value["sets"].as_array().map_or(0, Vec::len)
        );
        field("Dependency closure complete", &value["complete"]);
        for gap in value["gaps"].as_array().into_iter().flatten() {
            field("Gap", gap);
        }
        println!("Use --json to save the complete export manifest.");
    } else {
        field("Rebuilt sets", &value["rebuilt_sets"]);
    }
    Ok(())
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

pub fn work_timeline(value: &Value) -> Result<(), Error> {
    println!(
        "{}",
        crate::cli_spec::template("work_timeline", "title", &[])
    );
    for (label, key) in [
        ("Room", "room_name"),
        ("Instance", "origin_instance_id"),
        ("Instance path", "instance_dir"),
        ("Work", "work_id"),
    ] {
        field(label, &value[key]);
    }
    println!(
        "{}",
        crate::cli_spec::template(
            "work_timeline",
            "observed_at",
            &[("timeline_time", &timeline_time(&value["observed_at"]))]
        )
    );
    println!(
        "Current state read at: {}",
        timeline_time(&value["current"]["read_at"])
    );
    field("Freshness", &value["source"]["freshness"]);
    field("Current state", &value["current"]["state"]);
    field("Current version", &value["current"]["version"]);
    field("Claim generation", &value["current"]["claim_generation"]);
    field("Output generation", &value["current"]["target_generation"]);
    field("Factory", &value["current"]["factory"]["name"]);
    field(
        "Factory snapshot",
        &value["current"]["factory"]["snapshot_id"],
    );
    if value["current"]["assignment"].is_null() && value["current"]["state"] == "open" {
        println!(
            "{}",
            crate::cli_spec::template("work_timeline", "unassigned", &[])
        );
    }

    field(
        "Current output acceptance",
        &value["current"]["acceptance_status"]["state"],
    );
    field(
        "Acceptance reason",
        &value["current"]["acceptance_status"]["reason"],
    );
    if let Some(recorded) = value["current"]["acceptance_status"].get("recorded_state") {
        field("Recorded output acceptance", recorded);
    }
    if let Some(pending) = value["pending"].as_array() {
        if pending.is_empty() {
            println!(
                "{}",
                crate::cli_spec::template("work_timeline", "no_pending", &[])
            );
        }
        for wait in pending {
            println!(
                "{}",
                crate::cli_spec::template(
                    "work_timeline",
                    "next_participant",
                    &[
                        (
                            "timeline_actor",
                            &text(&wait["action"]["participant"]["id"])
                        ),
                        ("timeline_action", &text(&wait["action"]["kind"]))
                    ]
                )
            );
            field("  Action", &wait["action"]["key"]);
            field("  Claim generation", &wait["action"]["claim_generation"]);
            println!("  Ready at: {}", timeline_time(&wait["ready_at"]));
            field("  Current room access", &wait["action"]["room_access"]);
            field("  Open age (ms)", &wait["open_age_ms"]);
            if wait["first_participant_access"].is_object() {
                println!(
                    "{}",
                    crate::cli_spec::template(
                        "work_timeline",
                        "access_observed",
                        &[
                            (
                                "timeline_time",
                                &timeline_time(&wait["first_participant_access"]["at"])
                            ),
                            (
                                "timeline_operation",
                                &text(&wait["first_participant_access"]["operation"])
                            )
                        ]
                    )
                );
            } else {
                println!(
                    "{}",
                    crate::cli_spec::template("work_timeline", "access_unknown", &[])
                );
            }
        }
    }
    if value["pending_truncated"] == true || value["related_work_truncated"] == true {
        println!(
            "{}",
            crate::cli_spec::template("work_timeline", "partial", &[])
        );
    }
    field("Coverage", &value["coverage"]["status"]);
    if value["coverage"]["root_revisions"]["complete"] == false {
        println!(
            "{}",
            crate::cli_spec::template(
                "work_timeline",
                "missing_revisions",
                &[(
                    "timeline_revision",
                    &text(&value["coverage"]["root_revisions"]["first_version"])
                )]
            )
        );
    }
    let mut observed = false;
    for wait in value["pending"].as_array().into_iter().flatten() {
        let cause = &wait["cause"];
        if cause["status"] == "observed" && !cause["source"].is_null() {
            observed = true;
            println!("Observed cause: {}", text(&cause["kind"]));
            field("Cause source", &cause["source"]);
            field("Blocking room", &cause["blocking_work"]["room_name"]);
            field("Blocking Work", &cause["blocking_work"]["work_id"]);
        }
    }
    if !observed {
        println!(
            "{}",
            crate::cli_spec::template("work_timeline", "cause_unknown", &[])
        );
    }

    field(
        "Execution observation",
        &value["coverage"]["observed_execution"],
    );
    let rows = value["events"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|event| {
            let timestamp = timeline_time(&event["at"]);
            let timestamp = if timestamp.len() >= 19 {
                format!("{}Z", &timestamp[..19])
            } else {
                timestamp
            };
            let work = if event["work_id"] == value["work_id"] {
                "selected".into()
            } else {
                text(&event["work_id"]).chars().take(13).collect()
            };
            let operation = text(&event["operation"]);
            let operation = operation
                .strip_prefix("coord.work.")
                .unwrap_or(&operation)
                .to_owned();
            vec![
                timestamp,
                work,
                operation,
                text(&event["actor"]["id"]).chars().take(13).collect(),
                format!(
                    "{}/{}",
                    text(&event["claim_generation"]),
                    text(&event["target_generation"])
                ),
            ]
        })
        .collect::<Vec<_>>();
    if rows.is_empty() {
        println!(
            "{}",
            crate::cli_spec::template("work_timeline", "empty_events", &[])
        );
    } else {
        table(&["UTC", "WORK", "EVENT", "ACTOR", "CLAIM/OUT"], &rows);
        println!(
            "{}",
            crate::cli_spec::template("work_timeline", "detail", &[])
        );
    }
    if let Some(cursor) = value["next_after"].as_str() {
        let command = format!(
            "safeyolo --instance-dir {} coord work timeline {} {} --after {}",
            shlex::try_quote(&text(&value["instance_dir"]))?,
            shlex::try_quote(&text(&value["room_name"]))?,
            shlex::try_quote(&text(&value["work_id"]))?,
            shlex::try_quote(cursor)?
        );
        println!(
            "{}",
            crate::cli_spec::template("work_timeline", "continue", &[("command", &command)])
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapped_columns_keep_complete_unicode_values_and_alignment() {
        let project = format!("/project/{}", "λ".repeat(150));
        let rendered = table_text(
            &["NAME", "PROJECT", "HARNESS"],
            &[vec!["work".into(), project.clone(), "codex".into()]],
            100,
        );
        let mut lines = rendered.lines();
        let header = lines.next().unwrap();
        let start = header.find("PROJECT").unwrap();
        let end = header.find("HARNESS").unwrap() - 2;
        let lines = lines.collect::<Vec<_>>();
        assert!(lines.len() > 1);
        assert!(lines.iter().all(|line| line.chars().count() <= 100));
        let recovered = lines
            .iter()
            .map(|line| {
                line.chars()
                    .skip(start)
                    .take(end - start)
                    .collect::<String>()
                    .trim()
                    .to_owned()
            })
            .collect::<String>();
        assert_eq!(recovered, project);
        assert_eq!(lines[0].chars().skip(end + 2).collect::<String>(), "codex");
    }

    #[test]
    fn table_empty_cells_and_narrow_terminals_keep_the_same_text() {
        assert_eq!(table_text(&["A", "B"], &[], 100), "A  B\n");
        assert_eq!(
            table_text(&["A", "B"], &[vec!["".into(), "x".into()]], 1),
            "A  B\n   x\n"
        );
        assert_eq!(
            table_text(&["A", "B"], &[vec!["x".into(), "".into()]], 100),
            "A  B\nx\n"
        );
        assert_eq!(table_text(&[], &[], 0), "");
    }

    #[test]
    fn evidence_text_keeps_unicode_and_sanitizes_terminal_controls() {
        assert_eq!(text(&Value::Null), "unavailable");
        assert_eq!(text(&Value::Bool(false)), "no");
        assert_eq!(
            text(&serde_json::json!({"private": "field"})),
            "details available with --json"
        );
        assert_eq!(text(&Value::String("λ\u{1b}[2J".into())), "λ?");
    }

    #[test]
    fn forwarded_json_flags_and_unknown_timestamps_keep_their_meaning() {
        let args = ["--json", "agent", "start", "work", "--", "--json"].map(str::to_owned);
        assert_eq!(
            without_json(&args),
            ["agent", "start", "work", "--", "--json"]
        );
        assert_eq!(timeline_time(&Value::Null), "unknown");
        assert_eq!(timeline_time(&Value::String("0".into())), "unknown");
        assert_eq!(timeline_time(&serde_json::json!(0)), "1970-01-01T00:00:00Z");
    }
}
