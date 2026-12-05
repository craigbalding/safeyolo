//! Owning-host timeline navigation and a projected, local Factory snapshot.
//! All reads use the existing Work store/API. This view never records pickup.
use super::{
    Error, Path, open,
    work::{self, Actor},
};
use crate::operator_output::{self, text, timeline_time};
use serde_json::{Value, json};
use std::io::{self, IsTerminal, Write};

#[derive(Default)]
struct Options {
    after: String,
    limit: usize,
    state: Option<String>,
}

fn options(args: &[String]) -> Result<(Vec<&str>, Options), Error> {
    let mut positional = Vec::new();
    let mut result = Options {
        limit: 10,
        ..Options::default()
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if !arg.starts_with("--") {
            positional.push(arg.as_str());
            continue;
        }
        if !seen.insert(arg) {
            return Err(format!("duplicate option {arg}").into());
        }
        let value = args.next().ok_or("timeline option requires a value")?;
        match arg.as_str() {
            "--after" => result.after = value.clone(),
            "--limit" => {
                result.limit = value.parse()?;
                if !(1..=200).contains(&result.limit) {
                    return Err("limit must be 1..200".into());
                }
            }
            "--state" if ["open", "claimed", "done", "cancelled"].contains(&value.as_str()) => {
                result.state = Some(value.clone())
            }
            _ => return Err(format!("unknown timeline option or state: {arg}").into()),
        }
    }
    if positional.len() == 2 && !seen.iter().any(|arg| arg.as_str() == "--limit") {
        result.limit = 50;
    }
    Ok((positional, result))
}

fn fields(value: &Value, keys: &[&str]) -> Value {
    let mut result = json!({});
    for key in keys {
        if let Some(value) = value.get(key) {
            result[*key] = value.clone();
        }
    }
    result
}

fn failure(room: &str, id: Option<&str>, error: &Error) -> Value {
    let status = match error
        .downcast_ref::<work::WorkError>()
        .map(|e| e.0)
        .or_else(|| {
            error
                .downcast_ref::<crate::native_client::ApiError>()
                .map(|e| e.status)
        }) {
        Some(403) => "restricted",
        Some(404) => "unavailable",
        _ => "failed",
    };
    json!({"schema_version":1,"ok":false,"status":status,"room_name":room,"work_id":id,
        "error":{"message":error.to_string(),"retry":"Repeat this command for the same selected instance, room and Work after resolving the reported failure."}})
}

async fn admin(root: &Path, room: &str, query: &str) -> Result<Value, Error> {
    crate::native_client::admin(
        &root.join("config.toml"),
        &format!(
            "/admin/coord/rooms/{}/work?{query}",
            crate::coord_tools::segment(room)
        ),
        hyper::Method::GET,
        Value::Null,
        std::time::Duration::from_secs(5),
    )
    .await
}

pub(crate) async fn read(
    root: &Path,
    room: &str,
    id: &str,
    after: &str,
    limit: usize,
) -> Result<Value, Error> {
    let query = format!(
        "work_id={}&timeline=true&after={}&limit={limit}",
        crate::coord_tools::segment(id),
        crate::coord_tools::segment(after)
    );
    let value = match admin(root, room, &query).await {
        Ok(value) => value,
        Err(error) => {
            if error
                .downcast_ref::<crate::native_client::ApiError>()
                .is_some_and(|e| matches!(e.status, 403 | 404))
            {
                return Err(error);
            }
            // Local retained evidence is available to the owning host only.
            // Its cutoff freezes ages; a failed refresh is never an empty read.
            let mut conn = open(root)?;
            let refresh_error = error.to_string();
            let mut value = work::timeline::read(
                &mut conn,
                room,
                Actor::Operator,
                id,
                safeyolo_coord_timeline::PageOptions {
                    after,
                    limit,
                    stale: true,
                },
                None,
            )
            .map_err(|_| error)?;
            value["refresh_error"] = json!(refresh_error);
            value
        }
    };
    let metadata = open(root)
        .and_then(|mut conn| work::read(&mut conn, room, Actor::Operator, id).map_err(Into::into));
    Ok(finish_detail(root, value, metadata))
}

fn finish_detail(root: &Path, mut value: Value, metadata: Result<Value, Error>) -> Value {
    // Labels and exact publication metadata belong to the owning-host read.
    // Never join them to a different canonical Work version.
    if value["current"]["title"].is_null() {
        value["current"]["title"] = Value::Null;
    }
    match metadata {
        Ok(metadata) if metadata["version"] == value["current"]["version"] => {
            if value["current"]["title"].is_null() {
                value["current"]["title"] = metadata["title"].clone();
                value["current"]["external_ref"] = metadata["external_ref"].clone();
            }
            value["current"]["target_ref"] = metadata["target_ref"].clone();
            value["current"]["publication"] = fields(
                &metadata["output"],
                &[
                    "work_version",
                    "claim_generation",
                    "execution_outcome",
                    "published_at",
                ],
            );
        }
        Ok(_) => {
            value["metadata"] = json!({"status":"unavailable","reason":"Work changed during the metadata read; refresh the same Work"})
        }
        Err(error) => {
            value["metadata"] = json!({"status":"unavailable","reason":error.to_string()})
        }
    }
    value["instance_dir"] = json!(root);
    value["ok"] = json!(true);
    value["status"] = json!(if value["source"]["freshness"] == "stale" {
        "stale"
    } else if value["coverage"]["status"] == "partial" {
        "partial"
    } else if value["events"].as_array().is_some_and(Vec::is_empty) {
        "empty"
    } else {
        "current"
    });
    value
}

async fn listing(
    root: &Path,
    room: &str,
    options: &Options,
    factory: Option<(&str, &str)>,
) -> Result<Value, Error> {
    let mut query = format!(
        "after={}&limit={}{}",
        crate::coord_tools::segment(&options.after),
        options.limit,
        options
            .state
            .as_ref()
            .map(|s| format!("&state={s}"))
            .unwrap_or_default()
    );
    if factory.is_none() {
        query.push_str("&timeline_summaries=true");
    } else {
        query.push_str("&factory_report=true");
    }
    let (page, fresh) = match admin(root, room, &query).await {
        Ok(value) => (value, true),
        Err(error) => {
            if error
                .downcast_ref::<crate::native_client::ApiError>()
                .is_some_and(|e| matches!(e.status, 403 | 404))
            {
                return Err(error);
            }
            let mut conn = open(root)?;
            (
                work::list(
                    &mut conn,
                    room,
                    Actor::Operator,
                    &options.after,
                    options.limit,
                    options.state.as_deref(),
                )
                .map_err(|_| error)?,
                false,
            )
        }
    };
    let mut items = Vec::new();
    let mut summaries = Vec::new();
    // Select the audience and retained Factory before serializing any Work.
    for work in page["items"].as_array().into_iter().flatten() {
        if factory.is_some_and(|(name, snapshot)| {
            work["factory"]["reference"]["name"] != name
                || work["factory"]["reference"]["snapshot_id"] != snapshot
        }) {
            continue;
        }
        summaries.push(work.get("timeline_summary"));
        items.push(fields(
            work,
            &[
                "work_id",
                "title",
                "external_ref",
                "state",
                "version",
                "claim_generation",
                "target_generation",
            ],
        ));
    }
    if factory.is_none() {
        // A stopped or older proxy, or a failed individual projection, still
        // uses the ordinary detail path with its existing per-item recovery.
        let summaries = futures_util::future::join_all(items.iter().zip(summaries).map(
            |(item, summary)| async move {
                match summary {
                    Some(summary) => Ok(summary.clone()),
                    None => {
                        read(
                            root,
                            room,
                            item["work_id"].as_str().expect("listed work ID"),
                            "",
                            1,
                        )
                        .await
                    }
                }
            },
        ))
        .await;
        for (item, summary) in items.iter_mut().zip(summaries) {
            match summary {
                Ok(summary) => {
                    for key in ["state", "version", "claim_generation", "target_generation"] {
                        item[key] = summary["current"][key].clone();
                    }
                    for key in ["pending", "observed_at", "source", "status"] {
                        item[key] = summary[key].clone();
                    }
                }
                Err(error) => {
                    let failed = failure(room, item["work_id"].as_str(), &error);
                    item["status"] = failed["status"].clone();
                    item["error"] = failed["error"].clone();
                }
            }
        }
    }
    let mut result = json!({"schema_version":1,"kind":"work_timeline_list","ok":true,
        "status":if !fresh {"stale"} else if !page["next_after"].is_null() || items.iter().any(|item| matches!(item["status"].as_str(),Some("failed"|"unavailable"|"restricted"|"stale"))) {"partial"} else if items.is_empty() {"empty"} else {"current"},
        "room_name":room,"instance_dir":root,"source":{"recorder":page["source"]["recorder"].as_str().unwrap_or("owning_host_read"),"clock":"unix_ms","precision_ms":1,"freshness":if fresh {"current"} else {"stale"}},
        "observed_at":if fresh {page["observed_at"].as_i64().map_or_else(||json!(crate::coord_rooms::now()),|at|json!(at))} else {Value::Null},
        "items":items,"state_filter":options.state,"next_after":page["next_after"],"limit":options.limit});
    if factory.is_some() {
        result["supports_timeline_batch"] = page["supports_timeline_batch"].clone();
    }
    Ok(result)
}

fn prompt(message: &str) -> Result<String, Error> {
    print!("{message}");
    io::stdout().flush()?;
    let mut input = String::new();
    if io::stdin().read_line(&mut input)? == 0 {
        return Ok("q".into());
    }
    Ok(input.trim().into())
}

fn template(state: &str) -> String {
    crate::cli_spec::template("timeline_journey", state, &[])
}

fn show_list(page: &Value, slots: &[Value], filter: &str, offset: usize) {
    println!(
        "{} · Work timeline · {}",
        text(&page["room_name"]),
        text(&page["status"])
    );
    println!(
        "Observation cutoff: {}",
        timeline_time(&page["observed_at"])
    );
    println!("Filter: {filter} · position {}", offset + 1);
    for (i, item) in slots.iter().enumerate().skip(offset).take(10) {
        if !format!("{} {}", text(&item["title"]), text(&item["state"]))
            .to_lowercase()
            .contains(&filter.to_lowercase())
        {
            continue;
        }
        let mut interval = match item["pending"].as_array().and_then(|v| v.first()) {
            Some(wait) => format!(
                "{} {} · {} ms · cause {}",
                text(&wait["action"]["participant"]["id"]),
                text(&wait["action"]["kind"]),
                text(&wait["open_age_ms"]),
                cause_label(&wait["cause"])
            ),
            None => format!("no ready action shown · {}", text(&item["status"])),
        };
        if item["error"].is_object() {
            interval.push_str(&format!(
                " · retained; refresh {}",
                text(&item["error"]["message"])
            ));
        } else if item["source"]["freshness"] == "stale" {
            interval.push_str(" · retained; refresh unavailable");
        }
        println!(
            "{}",
            crate::cli_spec::template(
                "timeline_journey",
                "row",
                &[
                    ("timeline_row", &(i + 1).to_string()),
                    ("timeline_title", &text(&item["title"])),
                    ("timeline_state", &text(&item["state"])),
                    ("timeline_interval", &interval)
                ]
            )
        );
    }
    if slots.is_empty() {
        println!("{}", template("empty"));
    }
    if !page["next_after"].is_null() {
        println!("More Work is available; use n for the next source page.");
    }
}

fn show_detail(value: &Value, attempt: Option<i64>) -> Result<(), Error> {
    if value["ok"] == false {
        println!(
            "Work {} · {}: {}",
            text(&value["work_id"]),
            text(&value["status"]),
            text(&value["error"]["message"])
        );
        println!("{}", text(&value["error"]["retry"]));
        return Ok(());
    }
    println!(
        "{} · {}",
        text(&value["current"]["title"]),
        text(&value["status"])
    );
    let mut view = value.clone();
    if let Some(attempt) = attempt {
        println!("Selected attempt: claim generation {attempt}");
        view["pending"] = json!(
            value["pending"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|w| w["action"]["claim_generation"].as_i64() == Some(attempt))
                .collect::<Vec<_>>()
        );
        view["events"] = json!(
            value["events"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|e| e["claim_generation"].as_i64() == Some(attempt))
                .collect::<Vec<_>>()
        );
    }
    operator_output::work_timeline(&view)?;
    operator_output::field("Title source", &value["metadata"]["status"]);
    for event in view["events"].as_array().into_iter().flatten() {
        println!(
            "  {} · {} · {} · Work {} v{}",
            text(&event["event_id"]),
            text(&event["source"]),
            text(&event["operation"]),
            text(&event["work_id"]),
            text(&event["work_version"])
        );
    }
    if let Some(error) = value["refresh_error"].as_str() {
        println!(
            "Refresh failed: {}. Retained ages are frozen.",
            text(&json!(error))
        );
    }
    Ok(())
}

async fn detail(root: &Path, room: &str, id: &str, limit: usize) -> Result<bool, Error> {
    let initial = match read(root, room, id, "", limit).await {
        Ok(value) => value,
        Err(error) => {
            println!(
                "{}",
                text(&failure(room, Some(id), &error)["error"]["message"])
            );
            return Ok(false);
        }
    };
    // Each frame retains the exact Work, attempt and event page on Back.
    let mut stack = vec![(room.to_owned(), id.to_owned(), initial, None)];
    loop {
        let (room, id, value, attempt) = stack.last_mut().unwrap();
        show_detail(value, *attempt)?;
        let input = prompt(&template("detail_prompt"))?;
        match input.as_str() {
            "q" => return Ok(true),
            "" | "back" | "Back" | "\u{1b}" => {
                stack.pop();
                if stack.is_empty() {
                    return Ok(false);
                }
            }
            "r" | "n" => {
                let cursor = if input == "n" {
                    value["next_after"].as_str().unwrap_or("")
                } else {
                    ""
                };
                match read(root, room, id, cursor, limit).await {
                    Ok(next) if next["source"]["freshness"] != "stale" => *value = next,
                    Ok(_) => {
                        println!(
                            "Refresh failed; retaining the last successful observation and cutoff."
                        );
                    }
                    Err(error) => println!(
                        "Refresh failed: {}. Retaining the selected Work and cutoff.",
                        text(&json!(error.to_string()))
                    ),
                }
            }
            "b" => {
                // A recorded cause is explicit producer evidence, never inferred
                // from concurrent Work. The read rechecks the linked source.
                let blocker = value["pending"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|w| {
                        attempt.is_none_or(|generation| {
                            w["action"]["claim_generation"].as_i64() == Some(generation)
                        }) && w["cause"]["status"] == "observed"
                            && !w["cause"]["source"].is_null()
                    })
                    .find_map(|w| {
                        let b = &w["cause"]["blocking_work"];
                        Some((
                            b["room_name"].as_str()?.to_owned(),
                            b["work_id"].as_str()?.to_owned(),
                        ))
                    });
                if let Some((room, id)) = blocker {
                    match read(root, &room, &id, "", limit).await {
                        Ok(value) => stack.push((room, id, value, None)),
                        Err(error) => println!(
                            "Blocker read: {}",
                            text(&failure(&room, Some(&id), &error)["error"]["message"])
                        ),
                    }
                } else {
                    println!("{}", template("unknown_cause"));
                }
            }
            _ if input.starts_with("a ") => match input[2..].parse::<i64>() {
                Ok(generation)
                    if value["events"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .any(|e| e["claim_generation"].as_i64() == Some(generation)) =>
                {
                    *attempt = Some(generation)
                }
                _ => println!("Choose a claim generation shown in this event page."),
            },
            "all" => *attempt = None,
            _ => println!("{}", template("detail_prompt")),
        }
    }
}

pub(crate) async fn run(root: &Path, args: &[String]) -> Result<(), Error> {
    let (positional, mut options) = options(args)?;
    let (room, id) = match positional.as_slice() {
        [room] => (*room, None),
        [room, id] => (*room, Some(*id)),
        _ => return Err(crate::cli_spec::usage::COORD_WORK_TIMELINE.into()),
    };
    super::bootstrap(root)?;
    let interactive = id.is_none()
        && !operator_output::json_requested()
        && io::stdin().is_terminal()
        && io::stdout().is_terminal();
    let initial = match id {
        Some(id) => read(root, room, id, &options.after, options.limit).await,
        None => listing(root, room, &options, None).await,
    };
    let mut page = match initial {
        Ok(value) => value,
        Err(error) => {
            let mut value = failure(room, id, &error);
            value["instance_dir"] = json!(root);
            if operator_output::json_requested() {
                operator_output::json(&value)?;
            } else {
                println!(
                    "{}: {}",
                    text(&value["status"]),
                    text(&value["error"]["message"])
                );
                println!("{}", text(&value["error"]["retry"]));
            }
            return Err(error);
        }
    };
    if operator_output::json_requested() {
        return operator_output::json(&page);
    }
    if id.is_some() {
        return show_detail(&page, None);
    }
    let mut slots = page["items"].as_array().cloned().unwrap_or_default();
    let mut filter = String::new();
    let mut offset = 0;
    loop {
        show_list(&page, &slots, &filter, offset);
        if !interactive {
            return Ok(());
        }
        let input = prompt(&template("list_prompt"))?;
        match input.as_str() {
            "q" | "\u{1b}" => return Ok(()),
            "r" | "n" => {
                let previous_rows = slots.len();
                if input == "n" {
                    if offset + 10 < slots.len() {
                        offset += 10;
                        continue;
                    }
                    let Some(after) = page["next_after"].as_str() else {
                        continue;
                    };
                    options.after = after.into();
                }
                match listing(root, room, &options, None).await {
                    Ok(next) if next["source"]["freshness"] != "stale" => {
                        for item in next["items"].as_array().into_iter().flatten() {
                            if let Some(old) = slots
                                .iter_mut()
                                .find(|old| old["work_id"] == item["work_id"])
                            {
                                if matches!(
                                    item["status"].as_str(),
                                    Some("failed" | "unavailable" | "restricted" | "stale")
                                ) {
                                    old["error"] = item["error"].clone();
                                    old["source"]["freshness"] = json!("stale");
                                } else {
                                    *old = item.clone();
                                }
                            } else {
                                slots.push(item.clone());
                            }
                        }
                        page = next;
                        if input == "n" && slots.len() > previous_rows {
                            offset = previous_rows;
                        }
                    }
                    _ => println!(
                        "Refresh failed; retaining the last successful observation and cutoff."
                    ),
                }
            }
            "p" => offset = offset.saturating_sub(10),
            _ if input.starts_with('/') => {
                filter = input[1..].into();
                offset = 0;
            }
            _ => {
                if let Some(item) = input
                    .parse::<usize>()
                    .ok()
                    .and_then(|n| n.checked_sub(1))
                    .and_then(|n| slots.get(n))
                {
                    if detail(root, room, item["work_id"].as_str().unwrap(), options.limit).await? {
                        return Ok(());
                    }
                } else {
                    println!("{}", template("list_prompt"));
                }
            }
        }
    }
}

fn cause_label(cause: &Value) -> String {
    if cause["status"] == "observed" && !cause["source"].is_null() {
        format!(
            "{} · {}",
            text(&cause["kind"]),
            text(&cause["blocking_work"]["work_id"])
        )
    } else if cause.is_object() {
        text(&cause["status"])
    } else {
        text(cause)
    }
}

pub(crate) async fn factory_report(root: &Path, name: &str, args: &[String]) -> Result<(), Error> {
    let html = args.iter().any(|a| a == "--html");
    if html && operator_output::json_requested() {
        return Err("--json and --html are mutually exclusive".into());
    }
    let mut rest = Vec::new();
    let mut evidence = Value::Null;
    let mut audience = None;
    let mut seen = std::collections::BTreeSet::new();
    let mut arguments = args.iter();
    while let Some(arg) = arguments.next() {
        match arg.as_str() {
            "--html" => {}
            "--evidence" | "--audience" => {
                if !seen.insert(arg) {
                    return Err(format!("duplicate option {arg}").into());
                }
                let path = arguments
                    .next()
                    .ok_or("report option requires a file path")?;
                let value: Value = serde_json::from_slice(&std::fs::read(path)?)?;
                if arg == "--evidence" {
                    evidence = value;
                } else {
                    audience = Some(value);
                }
            }
            _ => rest.push(arg.clone()),
        }
    }
    let (positional, options) = options(&rest)?;
    if !positional.is_empty() || args.iter().filter(|a| a.as_str() == "--html").count() > 1 {
        return Err(crate::cli_spec::usage::FACTORY_REPORT.into());
    }
    let source_report = match read_factory_report(root, name, &options).await {
        Ok(value) => value,
        Err(error) => {
            if operator_output::json_requested() && audience.is_some() {
                operator_output::json(
                    &json!({"schema_version":1,"kind":"factory_report","ok":false,
                    "status":"unavailable","audience":"selected_report","exported_at":crate::coord_rooms::now(),
                    "error":{"message":"Selected source unavailable; no disclosed report was generated."}}),
                )?;
            } else if operator_output::json_requested() {
                let mut value = failure("", None, &error);
                value["room_name"] = Value::Null;
                value["instance_dir"] = json!(root);
                value["kind"] = json!("factory_report");
                value["factory"] = json!({"name":name});
                operator_output::json(&value)?;
            }
            return Err(error);
        }
    };
    let report = safeyolo_coord_timeline::monitor::build_report(
        &source_report,
        &evidence,
        audience.as_ref(),
        crate::coord_rooms::now(),
    )
    .map_err(|error| -> Error { error.into() })?;
    let status = report["status"].as_str().unwrap_or("partial");
    let snapshot_id = text(&report["factory"]["snapshot_id"]);
    if html {
        print!("{}", safeyolo_coord_timeline::monitor::report_html(&report));
    } else if operator_output::json_requested() {
        operator_output::json(&report)?;
    } else {
        println!(
            "{}",
            crate::cli_spec::template(
                "factory_report",
                "title",
                &[
                    ("factory", &text(&report["factory"]["name"])),
                    ("report_status", status)
                ]
            )
        );
        if report["audience"] == "operator_only" {
            println!(
                "{}",
                crate::cli_spec::template(
                    "factory_report",
                    "audience",
                    &[("factory_snapshot", &snapshot_id)]
                )
            );
        } else {
            println!("Audience: selected report. This file grants no source access.");
        }
        println!("Evidence cutoff: {}", timeline_time(&report["observed_at"]));
        println!(
            "{}",
            crate::cli_spec::template(
                "factory_report",
                "delay",
                &[("report_delay_ms", &text(&report["largest_delay_ms"]))]
            )
        );
        println!(
            "Oldest actionable wait: {} ms",
            text(&report["oldest_wait"]["elapsed_ms"])
        );
        println!(
            "Next investigation: {}",
            text(&report["next_investigation"])
        );
        println!("Exported: {}", timeline_time(&report["exported_at"]));
        for investigation in report["investigations"].as_array().into_iter().flatten() {
            println!(
                "{} · {} · {} · experiment {} ms · advisory allowance",
                text(&investigation["hypothesis"]),
                text(&investigation["owner"]),
                text(&investigation["disposition"]),
                text(&investigation["experiment_cost_ms"])
            );
        }
        for attempt in report["ci"].as_array().into_iter().flatten() {
            println!(
                "CI run {} attempt {} job {} · {} · provider wall {} ms · {}",
                text(&attempt["run_id"]),
                text(&attempt["run_attempt"]),
                text(&attempt["id"]),
                text(&attempt["origin"]),
                text(&attempt["provider_wall_ms"]),
                text(&attempt["url"])
            );
        }
        for page in report["timelines"].as_array().into_iter().flatten() {
            if page["ok"] == false {
                show_detail(page, None)?;
                continue;
            }
            for wait in page["pending"].as_array().into_iter().flatten() {
                println!(
                    "{} · {} {} · {} ms · cause {}",
                    text(&page["current"]["title"]),
                    text(&wait["action"]["participant"]["id"]),
                    text(&wait["action"]["kind"]),
                    text(&wait["open_age_ms"]),
                    cause_label(&wait["cause"])
                );
            }
        }
        if report["audience"] == "operator_only" {
            println!(
                "Open waits: safeyolo --instance-dir {} coord work timeline {}",
                shlex::try_quote(&root.display().to_string())?,
                shlex::try_quote(&text(&report["room_name"]))?
            );
        }
        if status == "empty" {
            println!("No Work in this Factory snapshot on this page.");
        }
        if !report["page"]["next_after"].is_null() {
            println!(
                "Continue: factory report {name} --after {}",
                text(&report["page"]["next_after"])
            );
        }
    }
    Ok(())
}

/// Keep the operator's selected order and each Work's own authorization,
/// error and retained-evidence fallback. Bound bytes and connection use by
/// requesting at most ten Works and 200 timeline events per batch.
async fn report_details(
    root: &Path,
    keys: &[(String, String)],
    limit: usize,
    supported: bool,
) -> Vec<Value> {
    let mut pages = Vec::with_capacity(keys.len());
    for adjacent in keys.chunk_by(|a, b| a.0 == b.0) {
        let room = &adjacent[0].0;
        for chunk in adjacent.chunks((200 / limit).clamp(1, 10)) {
            let ids: Vec<_> = chunk.iter().map(|(_, id)| id.as_str()).collect();
            let reply = if supported && ids.len() > 1 {
                let query = format!(
                    "timeline_ids={}&limit={limit}",
                    crate::coord_tools::segment(&json!(ids).to_string())
                );
                match admin(root, room, &query).await {
                    Ok(value) => Some(value),
                    Err(error)
                        if error
                            .downcast_ref::<crate::native_client::ApiError>()
                            .is_some_and(|e| matches!(e.status, 403 | 404)) =>
                    {
                        for id in ids {
                            pages.push(failure(room, Some(id), &error));
                        }
                        continue;
                    }
                    Err(_) => None,
                }
            } else {
                None
            };
            let batch = reply
                .as_ref()
                .and_then(|r| r["items"].as_array())
                .filter(|rows| {
                    rows.len() == ids.len()
                        && rows.iter().zip(&ids).all(|(r, id)| r["work_id"] == **id)
                });
            let Some(rows) = batch else {
                let reads = ids.iter().map(|id| async move {
                    read(root, room, id, "", limit)
                        .await
                        .unwrap_or_else(|e| failure(room, Some(id), &e))
                });
                pages.extend(futures_util::future::join_all(reads).await);
                continue;
            };
            let mut store = open(root);
            for (id, row) in ids.into_iter().zip(rows) {
                if let Some(value) = row.get("timeline") {
                    let metadata = match &mut store {
                        Ok(conn) => work::read(conn, room, Actor::Operator, id).map_err(Into::into),
                        Err(error) => Err(error.to_string().into()),
                    };
                    pages.push(finish_detail(root, value.clone(), metadata));
                } else if let Some(status @ (403 | 404)) = row["status"].as_u64() {
                    let error: Error =
                        Box::new(work::WorkError(status as u16, text(&row["error"])));
                    pages.push(failure(room, Some(id), &error));
                } else {
                    pages.push(
                        read(root, room, id, "", limit)
                            .await
                            .unwrap_or_else(|e| failure(room, Some(id), &e)),
                    );
                }
            }
        }
    }
    pages
}

async fn read_factory_report(root: &Path, name: &str, options: &Options) -> Result<Value, Error> {
    let (snapshot, _) = crate::factory::approved(root, name)?;
    let snapshot_id = snapshot.id()?;
    let page = listing(root, &snapshot.room, options, Some((name, &snapshot_id))).await?;
    let room = snapshot.room.as_str();
    let limit = options.limit;
    let keys: Vec<_> = page["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| item["work_id"].as_str())
        .map(|id| (room.to_owned(), id.to_owned()))
        .collect();
    let supported = page["supports_timeline_batch"] == true;
    let timelines = report_details(root, &keys, limit, supported).await;
    let mut blocker_keys = Vec::new();
    let mut selected = std::collections::BTreeSet::new();
    let current: std::collections::BTreeSet<_> = timelines
        .iter()
        .filter_map(|t| t["work_id"].as_str())
        .collect();
    for timeline in &timelines {
        for wait in timeline["pending"].as_array().into_iter().flatten() {
            let cause = &wait["cause"];
            if cause["status"] != "observed" || cause["source"].is_null() {
                continue;
            }
            let link = &cause["blocking_work"];
            if let (Some(room), Some(id)) = (link["room_name"].as_str(), link["work_id"].as_str()) {
                if current.contains(id)
                    || selected.len() >= options.limit
                    || !selected.insert((room.to_owned(), id.to_owned()))
                {
                    continue;
                }
                blocker_keys.push((room.to_owned(), id.to_owned()));
            }
        }
    }
    let blockers = report_details(root, &blocker_keys, limit, supported).await;
    let ended = timelines
        .iter()
        .flat_map(|t| t["events"].as_array().into_iter().flatten())
        .filter_map(|e| e["ended_handoff"]["ready_to_access_ms"].as_i64());
    let pending = timelines
        .iter()
        .flat_map(|t| t["pending"].as_array().into_iter().flatten())
        .filter_map(|wait| wait["ready_to_access_ms"].as_i64());
    let largest = ended.chain(pending).max();
    let status = if timelines.iter().any(|t| t["ok"] == false) {
        "partial"
    } else if page["status"] == "stale" || timelines.iter().any(|t| t["status"] == "stale") {
        "stale"
    } else if timelines.is_empty() {
        page["status"].as_str().unwrap_or("empty")
    } else {
        "partial"
    };
    let cutoff = timelines
        .iter()
        .filter_map(|t| t["observed_at"].as_i64())
        .min();
    Ok(
        json!({"schema_version":1,"kind":"factory_report","ok":true,"audience":"operator_only","factory":{"name":name,"snapshot_id":snapshot_id},
        "room_name":snapshot.room,"instance_dir":root,"status":status,"observed_at":cutoff,"page":fields(&page,&["source","next_after","limit","state_filter"]),
        "largest_delay_ms":largest,"next_investigation":null,"timelines":timelines,"blockers":blockers}),
    )
}
