use std::{collections::BTreeMap, io::Write as _, os::unix::fs::OpenOptionsExt as _, path::Path};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{Member, cli, items, members};
use crate::{Error, operator_views::safe, terminal_input::prompt};

#[derive(Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
struct Preferences {
    all: bool,
    muted: Vec<String>,
}

type File = BTreeMap<String, Preferences>;

fn member_key(choices: &[Member], name: &str) -> Result<String, Error> {
    Ok(cli::member(choices, name)?.id)
}

fn print_notices(
    state: &Value,
    previous: &mut BTreeMap<String, i64>,
    prefs: &Preferences,
    baseline: bool,
) {
    for work in items(state) {
        let (Some(id), Some(version)) = (work["work_id"].as_str(), work["version"].as_i64()) else {
            continue;
        };
        let observed = previous.insert(id.to_owned(), version);
        let agent = work["output"]["producer"]["id"]
            .as_str()
            .or(work["claim_agent_id"].as_str())
            .or(work["assignee"]["id"].as_str());
        if (prefs.all || work["operator_task"] == true)
            && observed != Some(version)
            && !baseline
            && !agent.is_some_and(|id| prefs.muted.iter().any(|muted| muted == id))
        {
            let state = if work["output"].is_object() {
                "Output available"
            } else {
                work["state"].as_str().unwrap_or_default()
            };
            println!(
                "{} · {} · version {version}",
                safe(work["title"].as_str().unwrap_or_default()),
                safe(state)
            );
        }
    }
}

pub(super) async fn run(config: &Path, room: &str, arguments: &[&str]) -> Result<(), Error> {
    let path = crate::native_config::read(config)?
        .data_dir()
        .join("coord-task-cli-notices.json");
    let mut preferences: File = match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => File::new(),
        Err(error) => return Err(error.into()),
    };
    let prefs = preferences.entry(room.into()).or_default();
    match arguments {
        [] => {
            let state = cli::state(config, room).await?;
            let mut observed = BTreeMap::new();
            print_notices(&state, &mut observed, prefs, true);
            println!(
                "Watching {} for {}. Ctrl-C stops.",
                safe(room),
                if prefs.all {
                    "all Work"
                } else {
                    "operator tasks"
                }
            );
            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => return Ok(()),
                    _ = tokio::time::sleep(std::time::Duration::from_secs(15)) => {}
                }
                let state = cli::state(config, room).await?;
                print_notices(&state, &mut observed, prefs, false);
            }
        }
        ["all"] => prefs.all = true,
        ["operator"] => prefs.all = false,
        [action @ ("mute" | "subscribe"), name @ ..] if name.len() <= 1 => {
            let current = members(&cli::state(config, room).await?);
            let name = match name {
                [name] if name.starts_with('#') => {
                    return Err("Use a name or omit it to choose from a fresh list.".into());
                }
                [name] => (*name).to_owned(),
                _ => {
                    for (index, member) in current.iter().enumerate() {
                        println!("#{}  {}", index + 1, safe(&member.name));
                    }
                    let Some(name) = prompt("Member name or #number: ")? else {
                        return Ok(());
                    };
                    name
                }
            };
            let id = member_key(&current, &name)?;
            prefs.muted.retain(|entry| entry != &id);
            if *action == "mute" {
                prefs.muted.push(id);
            }
        }
        _ => {
            return Err(
                "Unknown notice mode. Run safeyolo coord task notices --help for options.".into(),
            );
        }
    }
    let staging = path.with_extension(uuid::Uuid::new_v4().simple().to_string());
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&staging)?;
    file.write_all(&serde_json::to_vec(&preferences)?)?;
    std::fs::rename(staging, path)?;
    println!("Local notice preferences saved.");
    Ok(())
}
