//! Shared output mechanics. Each command owns the meaning of its human view.

use crate::Error;
use serde_json::Value;

/// Output format is explicit and independent of terminal detection. Arguments
/// after `--` belong to the launched program, not to the operator CLI.
pub fn json_requested() -> bool {
    std::env::args_os()
        .skip(1)
        .take_while(|arg| arg != "--")
        .any(|arg| arg == "--json")
}

pub fn without_json(args: &[String]) -> Vec<String> {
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

pub fn json(value: &Value) -> Result<(), Error> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

pub fn text(value: &Value) -> String {
    let text = match value {
        Value::Null => "unavailable".to_owned(),
        Value::String(text) => text.clone(),
        Value::Bool(value) => if *value { "yes" } else { "no" }.to_owned(),
        Value::Number(value) => value.to_string(),
        _ => return "details available with --json".to_owned(),
    };
    crate::network_guard::sanitize_with_limit(&text, usize::MAX)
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
    crate::network_guard::sanitize_with_limit(&display, usize::MAX)
}

pub fn instance_command(config: &std::path::Path) -> Result<String, Error> {
    crate::host_platform::with_config(
        config.to_owned(),
        crate::host_lifecycle::current_instance_command,
    )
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
                    crate::network_guard::sanitize_with_limit(&key.replace('_', " "), usize::MAX);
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
    let mut size = std::mem::MaybeUninit::<libc::winsize>::zeroed();
    let columns =
        if unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, size.as_mut_ptr()) } == 0 {
            usize::from(unsafe { size.assume_init() }.ws_col).max(1)
        } else {
            100
        };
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
    let print_row = |row: &[String]| {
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
                    print!("  ");
                }
                let text = cell.get(line).map(String::as_str).unwrap_or("");
                print!(
                    "{text}{}",
                    " ".repeat(if index == last {
                        0
                    } else {
                        widths[index].saturating_sub(text.chars().count())
                    })
                );
            }
            println!();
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

pub fn policy(value: &Value) -> Result<(), Error> {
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
        let defaults =
            crate::policy::parse_toml_document(include_str!("../config/native/policy.toml"))?;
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

/// Inspect the selected saved policy through the same loader as activation.
/// The absence of the Admin API cannot establish which policy is active.
pub fn saved_policy(config: &std::path::Path, error: &str) -> Result<Value, Error> {
    let config = crate::native_config::read(config)?;
    let path = config
        .policy_file
        .ok_or("this instance has no saved policy selected")?;
    let policy = crate::policy::Policy::from_native_candidate(
        &path,
        path.parent().ok_or("policy has no parent directory")?,
    )?;
    let mut value = policy
        .native_view(&path)
        .ok_or("saved native policy unavailable")?;
    value["saved"] = value
        .as_object_mut()
        .unwrap()
        .remove("effective")
        .unwrap_or(Value::Null);
    value["status"] = Value::String("saved_only; active policy unavailable".into());
    value["policy_file"] = serde_json::json!(path);
    value["active_error"] = Value::String(error.into());
    Ok(value)
}

pub fn coord(value: &Value) -> Result<(), Error> {
    if json_requested() {
        return json(value);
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
        if items.is_empty() {
            println!("No records in this selection.");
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
        field("Output acceptance", &selected["acceptance_status"]["state"]);
        field("Report author", &selected["author"]["id"]);
        field("Observation basis", &selected["basis"]);
        field(
            "Acceptance evidence",
            &selected["acceptance_status"]["reason"],
        );
        if let Some(markdown) = selected["markdown"].as_str() {
            println!(
                "{}",
                crate::network_guard::sanitize_with_limit(markdown, 4000)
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

pub(crate) fn timeline_time(value: &Value) -> String {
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

pub(crate) fn work_timeline(value: &Value) -> Result<(), Error> {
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
