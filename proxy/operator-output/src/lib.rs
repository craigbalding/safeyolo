//! Human views selected by the installed operator executable.

pub mod help;

#[cfg(test)]
use operator_output::without_json;
use operator_output::{json, json_requested, path, text, timeline_time};
use safeyolo_operator_cli::{cli_spec, operator_output};
use serde_json::Value;
type Error = Box<dyn std::error::Error + Send + Sync>;

pub fn install() {
    operator_output::set_renderer(operator_output::Renderer {
        field,
        evidence,
        table,
        rows,
        policy,
        coord,
        work_timeline,
        decision_tier1: decision_card::print_tier1,
        decision_tier2: decision_card::print_tier2,
        render_decision_tier1: decision_card::render_tier1_terminal,
        render_decision_tier2: decision_card::render_tier2_terminal,
    });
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
    let prerequisite = value.get("prerequisite").unwrap_or(value);
    if prerequisite["id"]
        .as_str()
        .is_some_and(|id| id.starts_with("prerequisite-"))
        && prerequisite["record"].is_object()
    {
        field("Prerequisite", &prerequisite["id"]);
        field("Version", &prerequisite["version"]);
        field("Operation", &prerequisite["operation_id"]);
        field("Attempts", &prerequisite["attempts"]);
        field("State", &prerequisite["record"]["state"]);
        field("Detail", &prerequisite["record"]["detail"]);
        field(
            "Recovery observation",
            &prerequisite["record"]["resolution"]["summary"],
        );
        println!("Use --json for full receipts, permissions and evidence.");
        return Ok(());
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
        } else if items[0]["signal"].is_object() {
            rows(
                items,
                &[
                    ("SIGNAL", "/signal/signal_id"),
                    ("KIND", "/signal/kind"),
                    ("STATE", "/signal/state"),
                    ("SUMMARY", "/signal/summary"),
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

/// Tier-1 and Tier-2 monochrome terminal renderers for `DecisionRecord`.
///
/// Tier 1 follows the three-tier operator-interaction contract: plain English,
/// full paths without ellipsis truncation, remote principals qualified as
/// `name@host`, `Watch out:` shown only for active risks/conflicts/gaps, and
/// untrusted text stripped of CSI/OSC escapes and fenced with `| ` on every
/// wrapped line.
pub mod decision_card {
    use safeyolo_audit_log::strip_terminal_escapes;
    use safeyolo_operator_cli::decision_record::{
        DecisionRecord, DecisionStatus, DecisionSubject, UntrustedContext,
    };

    pub fn terminal_columns() -> usize {
        let mut size = std::mem::MaybeUninit::<libc::winsize>::zeroed();
        if unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, size.as_mut_ptr()) } == 0 {
            let col = unsafe { size.assume_init() }.ws_col;
            if col > 0 {
                return usize::from(col).max(40);
            }
        }
        80
    }

    pub fn print_tier1(record: &DecisionRecord) {
        print!("{}", render_tier1_terminal(record));
    }

    pub fn print_tier2(record: &DecisionRecord) {
        print!("{}", render_tier2_terminal(record));
    }

    pub fn render_tier1_terminal(record: &DecisionRecord) -> String {
        render_tier1(record, terminal_columns())
    }

    pub fn render_tier2_terminal(record: &DecisionRecord) -> String {
        render_tier2(record, terminal_columns())
    }

    fn clean_inline(text: &str) -> String {
        strip_terminal_escapes(text)
            .replace('\n', " ")
            .trim()
            .to_owned()
    }

    /// Word-wrap `text` to `width` columns without breaking long path tokens with
    /// ellipsis. Returns at least one line (empty string if input is empty).
    fn wrap_words(text: &str, width: usize) -> Vec<String> {
        let max_width = width.max(20);
        let mut lines = Vec::new();
        let mut current = String::new();
        for word in text.split_whitespace() {
            if current.is_empty() {
                current.push_str(word);
            } else if current.chars().count() + 1 + word.chars().count() <= max_width {
                current.push(' ');
                current.push_str(word);
            } else {
                lines.push(current);
                current = word.to_owned();
            }
        }
        if !current.is_empty() || lines.is_empty() {
            lines.push(current);
        }
        lines
    }

    fn push_wrapped(output: &mut String, prefix: &str, cont: &str, text: &str, columns: usize) {
        let clean = clean_inline(text);
        let width = columns.saturating_sub(prefix.chars().count()).max(20);
        for (index, line) in wrap_words(&clean, width).into_iter().enumerate() {
            output.push_str(if index == 0 { prefix } else { cont });
            output.push_str(&line);
            output.push('\n');
        }
    }

    fn push_bullet(output: &mut String, text: &str, columns: usize) {
        push_wrapped(output, "    • ", "      ", text, columns);
    }

    fn push_fenced_untrusted(output: &mut String, context: &UntrustedContext, columns: usize) {
        let speaker = clean_inline(&context.speaker);
        let cleaned = strip_terminal_escapes(&context.text);
        let width = columns.saturating_sub(6).max(20);
        output.push_str(&format!("\n  {speaker} says (untrusted):\n"));
        let mut emitted = false;
        for raw_line in cleaned.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                if emitted {
                    output.push_str("    |\n");
                }
                continue;
            }
            for wrapped in wrap_words(trimmed, width) {
                output.push_str("    | ");
                output.push_str(&wrapped);
                output.push('\n');
                emitted = true;
            }
        }
        if !emitted {
            output.push_str("    | (empty)\n");
        }
    }

    pub fn render_tier1(record: &DecisionRecord, columns: usize) -> String {
        let mut out = String::new();
        let title = clean_inline(&record.title);
        let heading = match &record.status {
            DecisionStatus::Expired { ended_at } => {
                format!("{title}   [EXPIRED — {}]", clean_inline(ended_at))
            }
            DecisionStatus::Stale { reason } => {
                format!("{title}   [STALE — {}]", clean_inline(reason))
            }
            _ => title,
        };
        push_wrapped(&mut out, "", "", &heading, columns);
        out.push('\n');

        match &record.subject {
            DecisionSubject::SingleGrant {
                actor,
                target_label,
                credential,
                duration,
                ..
            } => {
                push_wrapped(
                    &mut out,
                    "  Access:      ",
                    "               ",
                    &format!("{} -> {}", actor.display_name(), target_label),
                    columns,
                );
                if let Some(credential) = credential {
                    push_wrapped(
                        &mut out,
                        "  Credential:  ",
                        "               ",
                        credential,
                        columns,
                    );
                }
                if !duration.is_empty() {
                    push_wrapped(
                        &mut out,
                        "  Duration:    ",
                        "               ",
                        duration,
                        columns,
                    );
                }
            }
            DecisionSubject::MultiParticipant {
                room,
                participants,
                duration,
            } => {
                let names: Vec<_> = participants
                    .iter()
                    .map(|p| clean_inline(&p.display_name()))
                    .collect();
                push_wrapped(
                    &mut out,
                    "  Room:        ",
                    "               ",
                    room,
                    columns,
                );
                push_wrapped(
                    &mut out,
                    "  Members:     ",
                    "               ",
                    &names.join(", "),
                    columns,
                );
                if !duration.is_empty() {
                    push_wrapped(
                        &mut out,
                        "  Duration:    ",
                        "               ",
                        duration,
                        columns,
                    );
                }
            }
            DecisionSubject::PolicyDiff {
                changed_sections, ..
            } => {
                let sections: Vec<_> = changed_sections.iter().map(|s| clean_inline(s)).collect();
                push_wrapped(
                    &mut out,
                    "  Changes:     ",
                    "               ",
                    &sections.join(", "),
                    columns,
                );
            }
            DecisionSubject::DiagnosticDisclosure {
                reader,
                subjects,
                history_range,
                duration,
                ..
            } => {
                let names: Vec<_> = subjects
                    .iter()
                    .map(|s| clean_inline(&s.display_name()))
                    .collect();
                push_wrapped(
                    &mut out,
                    "  Reader:      ",
                    "               ",
                    &format!("{}  ->  {}", reader.display_name(), names.join(", ")),
                    columns,
                );
                push_wrapped(
                    &mut out,
                    "  History:     ",
                    "               ",
                    history_range,
                    columns,
                );
                if !duration.is_empty() {
                    push_wrapped(
                        &mut out,
                        "  Duration:    ",
                        "               ",
                        duration,
                        columns,
                    );
                }
            }
        }

        if let Some(replaces) = &record.replaces {
            push_wrapped(
                &mut out,
                "  Replaces:    ",
                "               ",
                replaces,
                columns,
            );
        }
        match &record.status {
            DecisionStatus::Expired { .. } => {
                push_wrapped(
                    &mut out,
                    "  Status:      ",
                    "               ",
                    "Expired — can no longer be approved. Ask the agent to submit a fresh request.",
                    columns,
                );
            }
            DecisionStatus::Approved => {
                push_wrapped(
                    &mut out,
                    "  Status:      ",
                    "               ",
                    "Approved",
                    columns,
                );
            }
            DecisionStatus::Rejected => {
                push_wrapped(
                    &mut out,
                    "  Status:      ",
                    "               ",
                    "Rejected",
                    columns,
                );
            }
            DecisionStatus::Superseded => {
                push_wrapped(
                    &mut out,
                    "  Status:      ",
                    "               ",
                    "Superseded — can no longer be approved.",
                    columns,
                );
            }
            _ => {}
        }

        if !record.allows.is_empty() {
            let heading = if matches!(
                record.status,
                DecisionStatus::Expired { .. }
                    | DecisionStatus::Rejected
                    | DecisionStatus::Superseded
            ) {
                "Requested access"
            } else {
                "Allows"
            };
            out.push_str(&format!("\n  {heading}:\n"));
            for item in &record.allows {
                push_bullet(&mut out, item, columns);
            }
        }

        let has_watch_out = !record.consequences.is_empty()
            || !record.conflicts.is_empty()
            || !record.gaps.is_empty()
            || !record.analysis_complete;
        if has_watch_out {
            out.push_str("\n  Watch out:\n");
            for conflict in &record.conflicts {
                push_bullet(&mut out, &conflict.summary, columns);
            }
            for consequence in &record.consequences {
                push_bullet(&mut out, &consequence.headline, columns);
            }
            for gap in &record.gaps {
                push_bullet(&mut out, &gap.message, columns);
            }
            if !record.analysis_complete && record.gaps.is_empty() {
                push_bullet(
                    &mut out,
                    "Authority analysis is incomplete; indirect reach and conflicts may be unverified",
                    columns,
                );
            }
        }

        if let Some(untrusted) = &record.untrusted_context {
            push_fenced_untrusted(&mut out, untrusted, columns);
        }

        if !record.options.is_empty() && !matches!(record.status, DecisionStatus::Expired { .. }) {
            out.push('\n');
            for opt in &record.options {
                if let Some(note) = &opt.extra_scope_note {
                    push_wrapped(
                        &mut out,
                        "  ",
                        "      ",
                        &format!(
                            "[{}] {} ({})",
                            clean_inline(&opt.key),
                            clean_inline(&opt.label),
                            clean_inline(note)
                        ),
                        columns,
                    );
                }
            }
            let inline: Vec<_> = record
                .options
                .iter()
                .filter(|opt| opt.extra_scope_note.is_none())
                .map(|opt| format!("[{}] {}", clean_inline(&opt.key), clean_inline(&opt.label)))
                .collect();
            if !inline.is_empty() {
                let mut line = String::from("  ");
                for (index, item) in inline.iter().enumerate() {
                    let sep = if index == 0 { "" } else { "   " };
                    if index > 0
                        && line.chars().count() + sep.len() + item.chars().count() > columns
                    {
                        out.push_str(&line);
                        out.push('\n');
                        line = format!("  {item}");
                    } else {
                        line.push_str(sep);
                        line.push_str(item);
                    }
                }
                out.push_str(&line);
                out.push('\n');
            }
        }

        out
    }

    pub fn render_tier2(record: &DecisionRecord, columns: usize) -> String {
        let mut out = String::new();
        push_wrapped(&mut out, "Details: ", "         ", &record.title, columns);
        if let Some(display) = &record.evidence.instance_display {
            push_wrapped(
                &mut out,
                "  Instance:   ",
                "              ",
                display,
                columns,
            );
        }
        if let Some(id) = &record.evidence.instance_id {
            push_wrapped(&mut out, "              ", "              ", id, columns);
        }
        push_wrapped(
            &mut out,
            "  Before:     ",
            "              ",
            &record.evidence.before_summary,
            columns,
        );
        push_wrapped(
            &mut out,
            "  After:      ",
            "              ",
            &record.evidence.after_summary,
            columns,
        );
        for line in &record.evidence.after_lines {
            push_wrapped(&mut out, "              ", "              ", line, columns);
        }

        if !record.evidence.new_chains.is_empty() {
            out.push_str("\n  How new access is reached:\n");
            for chain in &record.evidence.new_chains {
                push_wrapped(&mut out, "    + ", "      ", chain, columns);
            }
        }

        if let Some(unchanged) = &record.evidence.unchanged_summary {
            out.push_str("\n  Existing access (unchanged):\n");
            push_bullet(&mut out, unchanged, columns);
        }

        if !record.conflicts.is_empty() {
            out.push_str("\n  Reviewer conflicts:\n");
            for conflict in &record.conflicts {
                push_bullet(&mut out, &conflict.summary, columns);
                if !conflict.reviewer_chain.is_empty() {
                    push_wrapped(
                        &mut out,
                        "      Reviewer path:    ",
                        "                        ",
                        &conflict.reviewer_chain.join(" -> "),
                        columns,
                    );
                }
                if !conflict.beneficiary_chain.is_empty() {
                    push_wrapped(
                        &mut out,
                        "      Beneficiary path: ",
                        "                        ",
                        &conflict.beneficiary_chain.join(" -> "),
                        columns,
                    );
                }
            }
        } else if record.analysis_complete {
            out.push_str("\n  Reviewer conflicts:  None\n");
        } else {
            out.push_str("\n  Reviewer conflicts:  Unknown (analysis incomplete)\n");
        }

        let show_coverage = record.evidence.owner_coverage.len() > 1
            || record
                .evidence
                .owner_coverage
                .iter()
                .any(|row| row.status != "current");
        if show_coverage {
            out.push_str("\n  Owner coverage:\n");
            for row in &record.evidence.owner_coverage {
                let observed = row
                    .observed_at_rfc3339
                    .as_deref()
                    .map(|ts| format!(" (observed {})", clean_inline(ts)))
                    .unwrap_or_default();
                push_bullet(
                    &mut out,
                    &format!(
                        "{} ({}): {}{}",
                        clean_inline(&row.owner_label),
                        clean_inline(&row.instance_id),
                        clean_inline(&row.status),
                        observed
                    ),
                    columns,
                );
            }
        }

        for section in &record.evidence.extra_sections {
            if section.lines.is_empty() {
                continue;
            }
            out.push_str(&format!("\n  {}:\n", clean_inline(&section.heading)));
            for line in &section.lines {
                push_bullet(&mut out, line, columns);
            }
        }

        out
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use safeyolo_operator_cli::decision_record::*;
        use serde_json::Value;

        fn sample_record() -> DecisionRecord {
            DecisionRecord {
            decision_id: "dec-1".into(),
            model_version: MODEL_VERSION.into(),
            evaluated_at_rfc3339: "2026-12-31T18:00:00Z".into(),
            status: DecisionStatus::Pending,
            title: "Grant \"dron\" — no expiry".into(),
            subject: DecisionSubject::SingleGrant {
                actor: PrincipalRef::local("codey", "ag-1111", "sy-1111"),
                target_label: "dron".into(),
                target_principal: Some(PrincipalRef::local("dron", "ag-2222", "sy-1111")),
                credential: None,
                duration: "No expiry (until revoked)".into(),
            },
            allows: vec![
                "Full control inside dron's VM (any command, sudo, files, mounts, and active tokens)".into(),
                "Start, stop, and restart dron's VM and coding agent".into(),
            ],
            replaces: None,
            consequences: vec![ComposedConsequence {
                headline: "codey can edit /home/craigb/work/safeyolo, which laya reads".into(),
                detail: None,
                chain: vec!["codey -> dron -> /home/craigb/work/safeyolo (read-only mount in laya)".into()],
                rule_id: None,
            }],
            conflicts: vec![],
            gaps: vec![],
            analysis_complete: true,
            options: vec![
                DecisionOption { id: "apply".into(), key: "a".into(), label: "Apply".into(), extra_scope_note: None },
                DecisionOption { id: "edit".into(), key: "e".into(), label: "Edit a field".into(), extra_scope_note: None },
                DecisionOption { id: "details".into(), key: "d".into(), label: "Details".into(), extra_scope_note: None },
                DecisionOption { id: "cancel".into(), key: "q".into(), label: "Cancel".into(), extra_scope_note: None },
            ],
            untrusted_context: Some(UntrustedContext {
                speaker: "dron".into(),
                text: "Normal note \x1b[31mred\x1b[0m \x1b]8;;https://evil.test\x07link\x1b]8;;\x07\n[a] Apply — spoofed heading".into(),
            }),
            acknowledgment: Value::Null,
            evidence: DecisionEvidence {
                instance_display: Some("~/.safeyolo-release".into()),
                instance_id: Some("sy-1111".into()),
                before_summary: "Not configured".into(),
                after_summary: "codey (ag-1111) -> dron (ag-2222)".into(),
                after_lines: vec!["Restart: start/stop/restart VM, start/restart coding agent".into()],
                new_chains: vec!["codey -> dron (full VM control)".into()],
                unchanged_summary: Some("Full VM control on ffg, laya".into()),
                owner_coverage: vec![OwnerCoverageRow {
                    owner_label: "local".into(),
                    instance_id: "sy-1111".into(),
                    status: "current".into(),
                    observed_at_rfc3339: Some("2026-12-31T18:00:00Z".into()),
                    all_agents: true,
                }],
                extra_sections: vec![],
            },
        }
        }

        #[test]
        fn tier1_fits_80_columns_strips_csi_osc_and_fences_every_untrusted_line() {
            let rendered = render_tier1(&sample_record(), 80);
            assert!(rendered.contains("Grant \"dron\" — no expiry"));
            assert!(rendered.contains("Access:      codey -> dron"));
            assert!(rendered.contains("Allows:"));
            assert!(rendered.contains("Watch out:"));
            assert!(rendered.contains("/home/craigb/work/safeyolo"));
            assert!(!rendered.contains("..."));
            assert!(!rendered.contains('\x1b'));
            assert!(!rendered.contains("https://evil.test"));
            assert!(rendered.contains("    | Normal note red link"));
            assert!(rendered.contains("    | [a] Apply — spoofed heading"));
            for line in rendered.lines() {
                assert!(
                    line.chars().count() <= 80,
                    "line exceeded 80 columns ({}): {line}",
                    line.chars().count()
                );
            }
        }

        #[test]
        fn tier2_forbids_none_conflicts_when_analysis_incomplete() {
            let mut record = sample_record();
            let complete = render_tier2(&record, 80);
            assert!(complete.contains("Reviewer conflicts:  None"));
            assert!(!complete.contains("Owner coverage:"));

            record.analysis_complete = false;
            let incomplete = render_tier2(&record, 80);
            assert!(!incomplete.contains("Reviewer conflicts:  None"));
            assert!(incomplete.contains("Reviewer conflicts:  Unknown (analysis incomplete)"));
        }

        #[test]
        fn remote_principal_renders_as_name_at_host() {
            let mut record = sample_record();
            record.subject = DecisionSubject::SingleGrant {
                actor: PrincipalRef::remote("ops", "ag-9999", "sy-9999", "prod-mac"),
                target_label: "dron".into(),
                target_principal: Some(PrincipalRef::local("dron", "ag-2222", "sy-1111")),
                credential: None,
                duration: "2h".into(),
            };
            let rendered = render_tier1(&record, 80);
            assert!(rendered.contains("ops@prod-mac -> dron"));
        }

        #[test]
        fn expired_status_and_incomplete_analysis_without_gaps_fit_80_columns() {
            let mut record = sample_record();
            record.status = DecisionStatus::Expired {
                ended_at: "2026-12-31T18:00:00Z".into(),
            };
            record.consequences.clear();
            record.conflicts.clear();
            record.gaps.clear();
            record.analysis_complete = false;
            let rendered = render_tier1(&record, 80);
            assert!(rendered.contains("Watch out:"));
            assert!(rendered.contains("Authority analysis is incomplete"));
            assert!(rendered.contains("Requested access:"));
            for line in rendered.lines() {
                assert!(
                    line.chars().count() <= 80,
                    "line exceeded 80 columns ({}): {line}",
                    line.chars().count()
                );
            }
        }
    }
}
