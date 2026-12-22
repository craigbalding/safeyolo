//! Inline approval review over the existing canonical snapshot and resolver.
use super::*;
use crate::coord_operator::signals::{WatchUpdate, approval_snapshot, follow};
use rustyline::{DefaultEditor, ExternalPrinter, error::ReadlineError};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    io::Write as _,
    sync::{Arc, Mutex},
};

mod expiry;

#[derive(Default)]
struct PendingRequests {
    agent: Option<String>,
    numbered: BTreeMap<usize, Value>,
    next_number: usize,
    deferred: BTreeSet<usize>,
    current: bool,
    // Freeze the displayed request while its input is being read. Subscriber
    // updates may update inventory, but never the meaning of an entered key.
    presented: Option<(usize, Value)>,
    listed: bool,
    waiting_count: usize,
}

fn message(state: &str, fields: &[(&str, &str)]) -> String {
    crate::cli_spec::template("watch", state, fields)
}

fn destination(view: &Value) -> String {
    let host = safe(text(&view["approval"]["target"]));
    if view["action"]["kind"] == "network_allow" {
        let port = view["action"]["port"]
            .as_u64()
            .or(view["authority"]["port"].as_u64());
        if let Some(port) = port {
            return format!(
                "{}:{port}",
                if host.contains(':') && !host.starts_with('[') {
                    format!("[{host}]")
                } else {
                    host
                }
            );
        }
    }
    host
}

fn invalid(view: &Value) -> String {
    let mut keys = choices(view)
        .into_iter()
        .map(|(key, _)| key)
        .collect::<Vec<_>>();
    keys.extend(["d", "l", "e", "q"]);
    let last = keys.pop().unwrap();
    message(
        "invalid",
        &[("choices", &format!("{} or {last}", keys.join(", ")))],
    )
}

impl PendingRequests {
    fn replace(&mut self, mut current: BTreeMap<String, Value>, fresh: bool) {
        if let Some(agent) = &self.agent {
            current.retain(|_, view| view["agent"] == *agent);
        }
        self.numbered.retain(|number, previous| {
            if let Some(value) = current.remove(text(&previous["approval_id"])) {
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
                        |(selected, _)| ready.iter().any(|(number, _)| **number == *selected),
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
            self.presented = Some((**number, (*view).clone()));
            return primary(view);
        }
        if ready.len() > 1 {
            self.listed = true;
            let mut output = format!("{}\n", message("list", &[]));
            for (number, view) in ready {
                let agent = safe(text(&view["agent"]));
                let width = self
                    .numbered
                    .values()
                    .map(|view| text(&view["agent"]).chars().count())
                    .max()
                    .unwrap_or(0);
                if crate::operator_actions::diagnostic_action(&view["action"]["action_id"]) {
                    writeln!(
                        output,
                        "  {number}  {agent:<width$}  {}",
                        safe(text(&view["summary"]))
                    )
                    .unwrap();
                    continue;
                }
                writeln!(
                    output,
                    "  {number}  {agent:<width$}  {} -> {}",
                    if view["action"]["kind"] == "credential_allow" {
                        "Credential"
                    } else if view["action"]["kind"] == "network_allow" {
                        "Network"
                    } else {
                        text(&view["action"]["kind"])
                    },
                    destination(view)
                )
                .unwrap();
            }
            output.push_str(&message("review_prompt", &[]));
            return output;
        }
        String::new()
    }
}

fn choices(view: &Value) -> Vec<(&str, &str)> {
    let available = view["options"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|option| option["status"] == "available")
        .collect::<Vec<_>>();
    available
        .iter()
        .filter_map(|option| {
            let id = option["id"].as_str()?;
            let key = match id {
                _ if available.len() == 1 => crate::cli_spec::watch_key("approve"),
                "run" | "once" => crate::cli_spec::watch_key("approve"),
                "persistent" | "remembered" => crate::cli_spec::watch_key("persistent"),
                "session" => crate::cli_spec::watch_key("session"),
                _ => return None,
            };
            Some((key, id))
        })
        .collect()
}

fn scope_label(view: &Value, id: &str) -> String {
    let agent = safe(text(&view["agent"]));
    let state = match (view["action"]["kind"].as_str(), id) {
        (Some("credential_allow"), "run") => "allow_credential_run",
        (Some("credential_allow"), "persistent") => "allow_credential_persistent",
        (_, "run") => "allow_run",
        (_, "persistent") => "allow_persistent",
        (_, "once") => "allow_once",
        (_, "session") => "allow_session",
        (_, "remembered") => "allow_remembered",
        _ => {
            let compact = host_approval::summary(view).is_some();
            return view["options"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|option| option["id"] == id)
                .map(|option| host_approval::option_effect(option, compact))
                .unwrap_or("Permission unavailable")
                .to_owned();
        }
    };
    message(state, &[("agent", &agent)])
}

fn display_value(value: &Value) -> String {
    match value {
        Value::Array(values) => values
            .iter()
            .map(display_value)
            .collect::<Vec<_>>()
            .join(", "),
        Value::Object(_) => safe(&value.to_string()),
        Value::Null => "unavailable".into(),
        _ => safe(value.as_str().unwrap_or(&value.to_string())),
    }
}

fn disclosure(view: &Value) -> String {
    let grant = view["result"]
        .get("diagnostic_selection")
        .or_else(|| view["result"].get("disclosure"))
        .unwrap_or(&view["action"]["grant"]);
    let scope = grant.get("diagnostics").unwrap_or(grant);
    let subjects = grant["targets"]
        .as_array()
        .map(|subjects| {
            subjects
                .iter()
                .map(|subject| safe(text(&subject["name"])))
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_else(|| "unavailable".into());
    let mut sources = Vec::new();
    if scope["audit"] == true {
        sources.push("retained audit events".to_owned());
    }
    if scope["runtime"] == true {
        sources.push("current runtime observations".to_owned());
    }
    let traffic = &scope["traffic"];
    let mut traffic_permissions = Vec::new();
    if traffic["metadata"] == true {
        traffic_permissions.push("enumerate retained HTTP metadata".to_owned());
    }
    if traffic["websocket"] == true {
        traffic_permissions.push(
            "WebSocket metadata and raw payloads in both directions (retained until eviction or proxy restart)"
                .to_owned(),
        );
    }
    if traffic["headers"] == true {
        traffic_permissions
            .push("read selected request and response headers by explicit request ID".to_owned());
    }
    if traffic["request_body"] == true {
        traffic_permissions.push("read selected request bodies by explicit request ID".to_owned());
    }
    if traffic["response_body"] == true {
        traffic_permissions.push("read selected response bodies by explicit request ID".to_owned());
    }
    sources.extend(traffic_permissions);
    for category in scope["system_categories"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        sources.push(
            match category {
                "coord_health" => "Coord health",
                "audit_health" => "audit health",
                "resource_summary" => "instance resource summary",
                "resource_detail" => "selected agents' retained resource details",
                "resource_instance_detail" => "all instance agents' resource details",
                "resource_events" => "historical resource conditions",
                _ => category,
            }
            .into(),
        );
    }
    for room in scope["rooms"].as_array().into_iter().flatten() {
        let mut selected = Vec::new();
        for key in ["history", "membership", "attention"] {
            if room[key] == true {
                selected.push(key);
            }
        }
        sources.push(format!(
            "room {}: {}",
            display_value(&room["room_id"]),
            selected.join(", ")
        ));
    }
    let range = format!(
        "{} to {}{}",
        scope["history"]["since"]
            .as_str()
            .unwrap_or("retained beginning"),
        scope["history"]["until"]
            .as_str()
            .unwrap_or("future records while access remains active"),
        if scope["history"]["future"] == true {
            "; includes selected future records"
        } else {
            "; fixed historical range"
        }
    );
    message(
        "disclosure",
        &[
            ("subjects", &subjects),
            ("sources", &sources.join("; ")),
            ("range", &range),
            (
                "lifetime",
                grant["expires_at"].as_str().unwrap_or("until revoked"),
            ),
            (
                "snapshot",
                if scope["snapshot"] == true {
                    "one bounded fixed collection; retained result expires after seven days"
                } else {
                    "each read rechecks current authority; previously disclosed bytes cannot be recalled"
                },
            ),
        ],
    )
}

pub(super) fn primary(view: &Value) -> String {
    if let Some(summary) = host_approval::summary(view) {
        let mut output = summary;
        writeln!(
            output,
            "Instance: {}",
            safe(&host_platform::config_path().display().to_string())
        )
        .unwrap();
        writeln!(output, "Approval: {}", safe(text(&view["approval_id"]))).unwrap();
        for (key, id) in choices(view) {
            writeln!(output, "  {key}  {}", scope_label(view, id)).unwrap();
        }
        output.push_str(&message("common_choices", &[]));
        output.push('\n');
        output.push_str(&message("choice_prompt", &[]));
        return output;
    }
    let agent = safe(text(&view["agent"]));
    let target = destination(view);
    let mut output = format!("{agent} -> {target}\n");
    match view["action"]["kind"].as_str() {
        Some("credential_allow") => {
            let count = view["request_history"]["equivalent_request_count"]
                .as_u64()
                .unwrap_or(1);
            let method = safe(text(&view["authority"]["method"]));
            let port = display_value(&view["authority"]["port"]);
            let path = view["request_history"]["path"]
                .as_str()
                .or(view["authority"]["path"].as_str());
            writeln!(
                output,
                "{}",
                message(
                    "credential_observed",
                    &[
                        ("method", &method),
                        (
                            "path",
                            &path
                                .map(|path| format!(" {}", safe(path)))
                                .unwrap_or_default()
                        ),
                        (
                            "scheme",
                            &safe(text(&view["authority"]["scheme"])).to_ascii_uppercase()
                        ),
                        ("port", &port),
                        ("count", &count.to_string()),
                        ("plural", if count == 1 { "" } else { "s" }),
                        (
                            "path_state",
                            if path.is_none() {
                                "; request path unavailable"
                            } else {
                                ""
                            }
                        )
                    ]
                )
            )
            .unwrap();
            let observations = view["action"]["credential_observations"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|observation| {
                    format!(
                        "{} in {}",
                        match observation["rule"].as_str() {
                            Some("anthropic") => "Anthropic-pattern value".to_owned(),
                            Some("unknown_secret") => "unknown_secret".to_owned(),
                            _ => safe(text(&observation["credential_type"])),
                        },
                        safe(text(&observation["header"]))
                    )
                })
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(
                output,
                "{}",
                message(
                    if view["action"]["credential_observations"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .any(|observation| observation["rule"] == "unknown_secret")
                    {
                        "credential_detection_unknown"
                    } else {
                        "credential_detection"
                    },
                    &[(
                        "detection",
                        if observations.is_empty() {
                            "unidentified credential"
                        } else {
                            &observations
                        }
                    )]
                )
            )
            .unwrap();
            let credential_count = view["action"]["credentials"].as_array().map_or(0, Vec::len);
            writeln!(
                output,
                "{}",
                message(
                    if credential_count > 1 {
                        "permission_credentials"
                    } else {
                        "permission_credential"
                    },
                    &[("credential_count", &credential_count.to_string())]
                )
            )
            .unwrap();
            writeln!(
                output,
                "{}",
                message(
                    if count == 1 {
                        "deny_credential"
                    } else {
                        "deny_credentials"
                    },
                    &[]
                )
            )
            .unwrap();
        }
        Some("network_allow") => {
            let count = view["request_history"]["equivalent_request_count"]
                .as_u64()
                .unwrap_or(1);
            writeln!(
                output,
                "{}",
                message(
                    "network_observed",
                    &[
                        (
                            "scheme",
                            &safe(text(&view["authority"]["scheme"])).to_ascii_uppercase()
                        ),
                        ("count", &count.to_string()),
                        ("plural", if count == 1 { "" } else { "s" })
                    ]
                )
            )
            .unwrap();
            writeln!(
                output,
                "{}",
                message("network_permission", &[("agent", &agent)])
            )
            .unwrap();
            writeln!(output, "{}", message("deny_network", &[])).unwrap();
        }
        Some("diagnostic_disclosure") => {
            writeln!(output, "{}", disclosure(view)).unwrap();
            writeln!(output, "{}", message("deny_disclosure", &[])).unwrap();
        }
        _ => {
            writeln!(output, "Effect: {}", safe(text(&view["effect"]))).unwrap();
            writeln!(output, "{}", message("deny_other", &[])).unwrap();
        }
    }
    for (key, id) in choices(view) {
        writeln!(output, "  {key}  {}", scope_label(view, id)).unwrap();
    }
    output.push_str(&message("common_choices", &[]));
    output.push('\n');
    output.push_str(&message("choice_prompt", &[]));
    output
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

fn details(
    config: &Path,
    number: usize,
    view: &Value,
    editor: &mut DefaultEditor,
    handle: &tokio::runtime::Handle,
) -> Result<(), Error> {
    let id = view["approval_id"]
        .as_str()
        .ok_or("approval identity unavailable")?;
    println!(
        "{}",
        message(
            "details",
            &[
                ("agent", text(&view["agent"])),
                ("number", &number.to_string())
            ]
        )
    );
    if view["action"]["kind"] == "credential_allow" {
        let observations = view["action"]["credential_observations"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|observation| {
                format!(
                    "{} in {}",
                    display_value(&observation["credential_type"]),
                    display_value(&observation["header"])
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        println!(
            "{}",
            message(
                "credential_details",
                &[
                    ("method", &display_value(&view["authority"]["method"])),
                    ("scheme", &display_value(&view["authority"]["scheme"])),
                    ("target", text(&view["approval"]["target"])),
                    ("port", &display_value(&view["authority"]["port"])),
                    (
                        "path",
                        view["request_history"]["path"]
                            .as_str()
                            .unwrap_or(" (request path unavailable)")
                    ),
                    ("detection", &observations)
                ]
            )
        );
    } else if host_approval::summary(view).is_some() {
        match handle.block_on(explain(config, id, None, None)) {
            Ok(value) => show_explanation(&value)?,
            Err(error) => println!(
                "Explanation unavailable: {}. Decision choices remain available.",
                safe(&error.to_string())
            ),
        }
    } else {
        show_review_fact("  Effect", &view["effect"]);
    }
    for (key, id) in choices(view) {
        println!("  {key}  {}", scope_label(view, id));
    }
    if view["action"]["kind"] == "diagnostic_disclosure" {
        println!("{}", disclosure(view));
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
    if usable {
        println!("  c  Ask the agent for context");
    }
    println!("{}", message("details_choices", &[]));
    loop {
        match line(editor, &message("details_prompt", &[]))?.as_deref() {
            None | Some("" | "b") => return Ok(()),
            Some("i") => show_approval_details(view)?,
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
            _ => println!("Choose i, b{}.", if usable { " or c" } else { "" }),
        }
    }
}

fn review(
    config: &Path,
    number: usize,
    entry: &Value,
    first: Option<String>,
    editor: &mut DefaultEditor,
    handle: &tokio::runtime::Handle,
    requests: &Mutex<PendingRequests>,
) -> Result<bool, Error> {
    let id = entry["approval_id"]
        .as_str()
        .ok_or("approval identity unavailable")?;
    let mut view = entry.clone();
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
        match answer.as_str() {
            "q" => return Ok(false),
            "" | "l" => {
                requests
                    .lock()
                    .map_err(|_| "pending view unavailable")?
                    .deferred
                    .insert(number);
                println!("{}", message("deferred", &[]));
                return Ok(true);
            }
            "e" if !uncertain && !needs_review => details(config, number, &view, editor, handle)?,
            "r" if uncertain || needs_review => match handle.block_on(approval(config, id, None)) {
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
                    print!("{}", primary(&view));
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
            },
            "a" | "p" | "s" | "d" if !uncertain && !needs_review => {
                let selected = choices(&view)
                    .into_iter()
                    .find(|(key, _)| *key == answer)
                    .map(|(_, id)| id);
                if answer != "d" && selected.is_none() {
                    println!("{}", invalid(&view));
                } else {
                    // Read current canonical content and effective option availability
                    // before deciding. Subscriber inventory is not decision authority.
                    let current = handle.block_on(approval(config, id, None));
                    match current {
                        Ok(current)
                            if matches!(
                                current["status"].as_str(),
                                Some("approved" | "rejected")
                            ) =>
                        {
                            println!(
                                "{}",
                                message("resolved", &[("number", &number.to_string())])
                            );
                            return Ok(true);
                        }
                        Ok(current)
                            if current["status"] != "pending"
                                || !same_approval_review(&current, &view)
                                || current["options"] != view["options"] =>
                        {
                            needs_review = true;
                            println!("{}", message("stale", &[("number", &number.to_string())]));
                        }
                        Err(_) => {
                            needs_review = true;
                            println!("{}", message("current_unavailable", &[]));
                        }
                        Ok(_) => match handle.block_on(resolve_preview(
                            config,
                            &view,
                            if answer == "d" { "reject" } else { "approve" },
                            None,
                            selected,
                        )) {
                            Ok(outcome)
                                if matches!(
                                    outcome["status"].as_str(),
                                    Some("stale" | "pending")
                                ) =>
                            {
                                needs_review = true;
                                println!(
                                    "{}",
                                    message("stale", &[("number", &number.to_string())])
                                );
                            }
                            Ok(outcome) => {
                                if outcome["result"]["applied"] == false
                                    || outcome["result"]["status"] == "failed"
                                {
                                    println!("{}", message("inactive", &[]));
                                    show_review_fact("Recovery", &outcome["result"]["recovery"]);
                                } else if answer == "d" && outcome["status"] == "rejected" {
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
                }
            }
            _ => println!(
                "{}",
                if uncertain || needs_review {
                    message("recovery_invalid", &[])
                } else {
                    invalid(&view)
                }
            ),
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
                                &crate::operator_output::path(config.parent().unwrap_or(config))
                            ),
                            ("cause", &safe(&error.to_string()))
                        ]
                    )
                );
                if crate::terminal_input::choice(
                    &message("unavailable_prompt", &[]),
                    &[
                        crate::cli_spec::watch_key("refresh"),
                        crate::cli_spec::watch_key("quit"),
                    ],
                    Some(crate::cli_spec::watch_key("quit")),
                    "Choose r or q.",
                )?
                .as_deref()
                    != Some(crate::cli_spec::watch_key("refresh"))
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
                let mut pending = requests.lock().map_err(|_| "pending view unavailable")?;
                pending.replace(snapshot, true);
                let output = pending.draw();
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
            let receiver = if !once {
                let mut printer = editor.create_external_printer()?;
                let received = requests.clone();
                let source = config.clone();
                Some(handle.spawn(async move {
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
                                    pending.draw()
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
                                WatchUpdate::StreamRecovered(notice) |
                                WatchUpdate::ApprovalsRecovered(notice) => {
                                    let mut output = format!("{notice}\n");
                                    if pending.current && pending.numbered.is_empty() && !empty_announced {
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
                }))
            } else {
                None
            };
            let result = (|| -> Result<(), Error> {
                loop {
                    if once {
                        let pending = requests.lock().map_err(|_| "pending view unavailable")?;
                        if pending
                            .numbered
                            .keys()
                            .all(|number| pending.deferred.contains(number))
                        {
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
                            eprintln!("Pending requests are unknown. Wait for refresh or press q to leave.");
                            continue;
                        }
                        if let Some((number, view)) = pending.presented.clone() {
                            Some((number, view, Some(answer.clone())))
                        } else if answer == "l" || answer.is_empty() {
                            let numbers = pending.numbered.keys().copied().collect::<Vec<_>>();
                            pending.deferred.extend(numbers);
                            pending.listed = false;
                            println!("{}", message("deferred", &[]));
                            continue;
                        } else if answer == "q" {
                            None
                        } else if let Ok(number) = answer.parse::<usize>() {
                            pending.numbered.get(&number).cloned().map(|view| {
                                pending.presented = Some((number, view.clone()));
                                pending.waiting_count = pending.numbered.len().saturating_sub(1);
                                print!("{}", primary(&view));
                                let _ = std::io::stdout().flush();
                                (number, view, None)
                            })
                        } else {
                            None
                        }
                    };
                    if answer == "q" && selected.is_none() {
                        break;
                    }
                    if let Some((number, view, first)) = selected {
                        if !review(
                            &config,
                            number,
                            &view,
                            first,
                            &mut editor,
                            &handle,
                            &requests,
                        )? {
                            break;
                        }
                        let snapshot = handle.block_on(approval_snapshot(&config))?;
                        let mut pending =
                            requests.lock().map_err(|_| "pending view unavailable")?;
                        pending.presented = None;
                        pending.listed = false;
                        pending.replace(snapshot, true);
                        print!("{}", pending.draw());
                    } else {
                        if once {
                            eprintln!("Choose a displayed request number, l or q.");
                        } else {
                            eprintln!("Choose a displayed request number, expiry, l or q.");
                        }
                    }
                    std::io::stdout().flush()?;
                    if once {
                        let pending = requests.lock().map_err(|_| "pending view unavailable")?;
                        if pending
                            .numbered
                            .keys()
                            .all(|number| pending.deferred.contains(number))
                        {
                            break;
                        }
                    }
                }
                Ok(())
            })();
            if let Some(notices) = expiry_notices {
                notices.abort();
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

    fn view(grant: Value) -> Value {
        json!({"agent":"agent-a","approval":{"target":"local"},
            "action":{"kind":"diagnostic_disclosure","grant":grant},
            "options":[], "result":{}})
    }

    #[test]
    fn review_displays_the_exact_selected_diagnostic_permissions() {
        let view = view(
            json!({"targets":[{"name":"agent-a"}],"expires_at":"2027-01-01T00:00:00Z",
            "diagnostics":{"audit":true,"runtime":false,"traffic":{"websocket":true,"request_body":true},
                "system_categories":["coord_health"],"rooms":[],"history":{"since":null,"until":null,"future":true},"snapshot":false}}),
        );
        let shown = disclosure(&view);
        assert!(shown.contains("agent-a"));
        assert!(shown.contains("retained audit events"));
        assert!(shown.contains("WebSocket metadata and raw payloads"));
        assert!(shown.contains("read selected request bodies"));
        assert!(shown.contains("Coord health"));
        assert!(shown.contains("2027-01-01T00:00:00Z"));
        assert!(!shown.contains("current runtime observations"));
        assert!(!shown.contains("enumerate retained HTTP metadata"));
        assert!(!shown.contains("read selected response bodies"));
    }

    #[test]
    fn review_uses_the_narrowed_selection() {
        let mut approval = view(
            json!({"diagnostics":{"traffic":{"websocket":true,"request_body":true,"metadata":true,"headers":true,"response_body":true}}}),
        );
        approval["result"]["diagnostic_selection"] = json!({
            "targets":[{"name":"producer"}],
            "diagnostics":{"audit":false,"runtime":false,"rooms":[],"system_categories":[],
               "traffic":{"metadata":true,"headers":true,"response_body":true},
               "history":{"since":null,"until":null,"future":true},"snapshot":false}
        });
        let shown = disclosure(&approval);
        assert!(shown.contains("enumerate retained HTTP metadata"));
        assert!(shown.contains("selected request and response headers"));
        assert!(shown.contains("selected response bodies"));
        assert!(!shown.contains("WebSocket metadata"));
        assert!(!shown.contains("selected request bodies"));
    }

    #[test]
    fn review_of_legacy_scope_does_not_invent_traffic_permissions() {
        let view = view(json!({"targets":[{"name":"agent-a"}],"expires_at":null,
            "diagnostics":{"audit":true,"runtime":false,"system_categories":[],"rooms":[],
                "history":{"since":null,"until":null,"future":false},"snapshot":false}}));
        let shown = disclosure(&view);
        assert!(shown.contains("retained audit events"));
        assert!(!shown.contains("enumerate retained HTTP metadata"));
        assert!(!shown.contains("WebSocket metadata"));
        assert!(!shown.contains("selected request and response headers"));
        assert!(!shown.contains("selected request bodies"));
        assert!(!shown.contains("selected response bodies"));
    }
}
