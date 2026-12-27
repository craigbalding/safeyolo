use std::{io::Write, os::unix::fs::OpenOptionsExt, path::Path, time::Duration};

use hyper::Method;
use serde_json::{Value, json};

use super::{Decision, Intent, Member, Request, Selection, items, members};
use crate::{
    Error,
    command_centre::{Host, devices::browser},
    coord_tools::segment,
    native_client::admin,
    operator_views::{json_text, safe},
    terminal_input::prompt,
};

const HELP: &str = "safeyolo coord task pair
safeyolo coord task sessions
safeyolo coord task revoke SESSION
safeyolo coord task list ROOM
safeyolo coord task create ROOM MEMBER TITLE DETAILS_FILE
safeyolo coord task review ROOM
safeyolo coord task retry RECEIPT_FILE
safeyolo coord task notices ROOM [all|operator|mute [NAME]|subscribe [NAME]]

Use a display name for MEMBER. Use - to read the details from standard input.
Review uses numbers from the list it displays.";

async fn read(config: &Path, path: &str) -> Result<Value, Error> {
    admin(
        config,
        path,
        Method::GET,
        Value::Null,
        Duration::from_secs(8),
    )
    .await
    .map_err(|error| {
        if error.is::<tokio::time::error::Elapsed>() {
            "The host did not answer the Work read. Try again when it is available.".into()
        } else {
            error
        }
    })
}

pub(super) async fn state(config: &Path, room: &str) -> Result<Value, Error> {
    read(
        config,
        &format!("/admin/coord/rooms/{}/state", segment(room)),
    )
    .await
}

fn show_items(items: &[Value]) {
    for (index, item) in items.iter().enumerate() {
        println!(
            "{}  {}  {}",
            index + 1,
            safe(item["state"].as_str().unwrap_or("Work")),
            safe(item["title"].as_str().unwrap_or_default())
        );
    }
}

pub(super) fn member(selected: &[Member], name: &str) -> Result<Member, Error> {
    if let Some(number) = name.strip_prefix('#') {
        return pick(selected, number)
            .cloned()
            .ok_or_else(|| "Select a displayed member.".into());
    }
    let mut matching = selected.iter().filter(|member| member.name == name);
    let entry = matching
        .next()
        .ok_or("No eligible member has that display name.")?;
    if matching.next().is_some() {
        return Err("That name is ambiguous. Use a number from the displayed member list.".into());
    }
    Ok(entry.clone())
}

fn pick<'a, T>(snapshot: &'a [T], choice: &str) -> Option<&'a T> {
    snapshot.get(choice.parse::<usize>().ok()?.checked_sub(1)?)
}

async fn submit(config: &Path, request: &Request, receipt: &Path) -> Result<(), Error> {
    let mut native = serde_json::to_value(request.mutation()?)?;
    native["operation_id"] = json!(request.operation_id);
    let result = admin(
        config,
        &format!("/admin/coord/rooms/{}/work", segment(&request.room)),
        Method::POST,
        native,
        Duration::from_secs(60),
    )
    .await;
    match result {
        Ok(value) => {
            if crate::operator_output::json_requested() {
                print!("{}", json_text(&value)?);
            } else {
                println!(
                    "Work {} · version {}",
                    safe(value["work"]["work_id"].as_str().unwrap_or_default()),
                    value["work"]["version"]
                );
            }
            if let Err(error) = std::fs::remove_file(receipt) {
                eprintln!(
                    "Work is recorded. The recovery file remains at {} ({error}).",
                    safe(&receipt.display().to_string())
                );
            }
            Ok(())
        }
        Err(error) => {
            let path = receipt.display().to_string();
            let root = config
                .parent()
                .ok_or("Instance root unavailable.")?
                .display()
                .to_string();
            let work = request.work_id().map_or_else(
                || format!("Create operation {}", request.operation_id),
                |id| format!("Work {}", safe(id)),
            );
            let detail = if error.is::<tokio::time::error::Elapsed>() {
                "The host did not confirm the change. It may already be recorded.".into()
            } else {
                error.to_string()
            };
            Err(format!(
                "{work}. {detail}\nRetry the same saved change with safeyolo --instance-dir {} coord task retry {}",
                shlex::try_quote(&root)?,
                shlex::try_quote(&path)?
            )
            .into())
        }
    }
}

async fn save_and_submit(config: &Path, room: &str, intent: Intent) -> Result<(), Error> {
    let request = Request {
        room: room.into(),
        operation_id: uuid::Uuid::new_v4().to_string(),
        intent,
    };
    request.mutation()?;
    let data = crate::native_config::read(config)?.data_dir();
    let receipt = data.join(format!("coord-task-{}.json", request.operation_id));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&receipt)?;
    file.write_all(&serde_json::to_vec(&request)?)?;
    file.sync_all()?;
    submit(config, &request, &receipt).await
}

async fn review(config: &Path, room: &str) -> Result<(), Error> {
    let state = state(config, room).await?;
    let rows = items(&state);
    if rows.is_empty() {
        println!("There is no Work to review.");
        return Ok(());
    }
    show_items(&rows);
    let Some(answer) = prompt("Work number (Enter to exit): ")? else {
        return Ok(());
    };
    if answer.is_empty() {
        return Ok(());
    }
    let selected = pick(&rows, &answer).ok_or("Select a Work number from the displayed list.")?;
    let id = selected["work_id"]
        .as_str()
        .ok_or("Work identity unavailable.")?;
    let value = read(
        config,
        &format!(
            "/admin/coord/rooms/{}/work?work_id={}",
            segment(room),
            segment(id)
        ),
    )
    .await?;
    if value["version"] != selected["version"] {
        return Err(format!("Work {} changed. Run coord task review again.", safe(id)).into());
    }
    let work = Selection::from_work(&value)?;
    println!(
        "{} · {} · version {}",
        safe(value["title"].as_str().unwrap_or_default()),
        safe(id),
        work.version
    );
    if let Some(summary) = value["output"]["summary"]
        .as_str()
        .or(value["short_result"].as_str())
    {
        println!("Agent summary (untrusted)\n{}", safe(summary));
    }
    if let Some(target) = value["target_ref"].as_str() {
        println!("Output reference  {}", safe(target));
    }
    if let Some(refs) = value["output"]["evidence_refs"].as_array() {
        for reference in refs.iter().filter_map(Value::as_str) {
            println!("Evidence  {}", safe(reference));
        }
    }
    let artifact = value["output"]["artifact_base64"].as_str();
    let options = if artifact.is_some() {
        "Accept, reject, continue, reassign, cancel, or export (Enter to exit): "
    } else {
        "Accept, reject, continue, reassign, or cancel (Enter to exit): "
    };
    let decision = loop {
        let Some(decision) = prompt(options)? else {
            return Ok(());
        };
        match (artifact, decision.as_str()) {
            (Some(artifact), "export") => {
                let Some(path) = prompt("Save retained output to a new file: ")? else {
                    return Ok(());
                };
                if !path.is_empty() {
                    use base64::Engine as _;
                    let bytes = base64::engine::general_purpose::STANDARD.decode(artifact)?;
                    let mut file = std::fs::OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .mode(0o600)
                        .open(&path)?;
                    file.write_all(&bytes)?;
                    println!("Saved retained output for {}.", safe(id));
                }
            }
            _ => break decision,
        }
    };
    let decision = match decision.to_ascii_lowercase().as_str() {
        "" => return Ok(()),
        "accept" => Decision::Accept,
        "reject" => Decision::Reject,
        "continue" => Decision::Continue,
        "reassign" => Decision::Reassign,
        "cancel" => Decision::Cancel,
        _ => return Err("Choose a displayed decision.".into()),
    };
    let (reason, member, confirm_version) = if matches!(decision, Decision::Reassign) {
        let available = members(&state);
        for (index, entry) in available.iter().enumerate() {
            println!("#{}  {}", index + 1, safe(&entry.name));
        }
        let Some(name) = prompt("Member name or #number: ")? else {
            return Ok(());
        };
        let member = member(&available, &name)?;
        if work.state == "claimed" {
            println!(
                "Reassigning changes the active claim. An existing command may still be running."
            );
        }
        let confirmation = prompt(&format!("Reassign to {}? [y/N]: ", safe(&member.name)))?;
        if !confirmation.is_some_and(|answer| {
            answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes")
        }) {
            return Ok(());
        }
        (String::new(), Some(member), Some(work.version))
    } else {
        let Some(reason) = prompt("Reason: ")? else {
            return Ok(());
        };
        (reason, None, None)
    };
    save_and_submit(
        config,
        room,
        Intent::Decide {
            work,
            decision,
            reason,
            member,
            confirm_version,
        },
    )
    .await
}

pub(in crate::coord_rooms) async fn run(config: &Path, args: &[String]) -> Result<(), Error> {
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        [] | ["--help"] => println!("{HELP}"),
        ["pair"] => {
            let owner = read(config, "/admin/instance").await?;
            let config = crate::native_config::read(config)?;
            let host =
                Host::from_config(&config)?.ok_or("Commander Tailnet publication unavailable.")?;
            if owner["safeyolo_instance_id"].as_str() != Some(host.instance_id()?.as_str()) {
                return Err(
                    "The running instance differs from the selected Commander profile.".into(),
                );
            }
            let origin = host.browser_origin()?;
            let invite = browser::invite(&config.data_dir())?;
            println!("{origin}/coord-chat/#{}", invite.as_str());
            eprintln!(
                "Open this one-time link in Chrome within {} minutes.",
                browser::INVITE_MINUTES
            );
        }
        ["sessions"] => print!(
            "{}",
            json_text(&browser::list(
                &crate::native_config::read(config)?.data_dir()
            )?)?
        ),
        ["revoke", id] => {
            if !browser::revoke(&crate::native_config::read(config)?.data_dir(), id)? {
                return Err("Browser session not found.".into());
            }
            println!("Browser session revoked.");
        }
        ["list", room] => {
            let state = state(config, room).await?;
            let rows = items(&state);
            if crate::operator_output::json_requested() {
                print!(
                    "{}",
                    json_text(&json!({"work":rows,"members":members(&state)}))?
                );
            } else {
                show_items(&rows);
            }
        }
        ["create", room, name, title, source] => {
            use std::io::Read as _;
            let available = members(&state(config, room).await?);
            if name.starts_with('#') {
                return Err("Use a member display name, or run coord task review for numbered reassignment.".into());
            }
            let member = member(&available, name)?;
            let input: Box<dyn std::io::Read> = if *source == "-" {
                Box::new(std::io::stdin().lock())
            } else {
                Box::new(std::fs::File::open(source)?)
            };
            let mut details = String::new();
            input
                .take(super::super::work::MAX_REQUEST_BYTES as u64 + 1)
                .read_to_string(&mut details)?;
            save_and_submit(
                config,
                room,
                Intent::Create {
                    member,
                    title: (*title).into(),
                    details,
                },
            )
            .await?;
        }
        ["review", room] => review(config, room).await?,
        ["notices", room, options @ ..] => super::notices::run(config, room, options).await?,
        ["retry", path] => {
            let path = Path::new(path);
            let request: Request = serde_json::from_slice(&std::fs::read(path)?)?;
            let expected = format!("coord-task-{}.json", request.operation_id);
            if path.file_name().and_then(|name| name.to_str()) != Some(expected.as_str()) {
                return Err("Use the original Coord task recovery file.".into());
            }
            submit(config, &request, path).await?;
        }
        _ => return Err(HELP.into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn number_uses_the_rendered_snapshot() {
        let displayed = ["work-second", "work-first"];
        let refreshed = ["work-first", "work-second"];
        assert_ne!(pick(&displayed, "1"), pick(&refreshed, "1"));
        assert_eq!(pick(&displayed, "1"), Some(&"work-second"));
        assert!(pick(&displayed, "0").is_none());
    }
}
