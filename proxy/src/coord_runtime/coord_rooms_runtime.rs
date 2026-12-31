//! Coord CLI, inventory, status diagnostics, and inline Coord test suites
//! layered above `safeyolo_proxy::coord_rooms`.

pub use safeyolo_proxy::coord_rooms::*;

#[path = "../coord_rooms/inventory.rs"]
pub mod inventory;
#[path = "../coord_rooms/records_cli.rs"]
mod records_cli;
#[path = "../coord_rooms/signals_cli.rs"]
mod signals_cli;
#[path = "../coord_rooms/timeline_cli.rs"]
pub mod timeline_cli;
#[path = "../coord_rooms/watch_cli.rs"]
pub mod watch_cli;
#[path = "../coord_rooms/work_cli.rs"]
mod work_cli;

pub use inventory::HELP as INVENTORY_HELP;

use crate::Error;
use serde_json::{Value, json};
use std::{path::Path, time::Duration};

pub async fn status(root: &Path) -> Result<Value, Error> {
    let mut status = safeyolo_proxy::coord_rooms::broker_status(root).await?;
    if status.get("process").is_some() {
        status["delivery"] =
            crate::agent_api::coord::outbox::diagnostics(&directory(root)?.join("v0.db"))
                .unwrap_or(json!({"availability":"unavailable"}));
    }
    Ok(status)
}

pub async fn run(config: &Path, arguments: &[String]) -> Result<(), Error> {
    let selected_arguments = crate::operator_output::without_json(arguments);
    let arguments = selected_arguments.as_slice();
    if arguments
        .first()
        .is_some_and(|kind| matches!(kind.as_str(), "completion-notes" | "proposals"))
    {
        let arguments = arguments
            .iter()
            .map(std::ffi::OsString::from)
            .collect::<Vec<_>>();
        return crate::factory_proposals::run_operator(config, &arguments).await;
    }
    if arguments
        .first()
        .is_some_and(|command| command == "dispatch-trigger")
    {
        return crate::dispatch::request::run(config, &arguments[1..]).await;
    }
    let root = config.parent().ok_or("instance root is missing")?;
    if let [kind, options @ ..] = arguments
        && matches!(kind.as_str(), "status" | "state")
        && !options.is_empty()
    {
        if options == ["--help"] {
            println!("{}", room_status::HELP);
            return Ok(());
        }
        let (room, json) = match options {
            [room] => (room, false),
            [room, flag] if flag == "--json" => (room, true),
            _ => return Err(room_status::HELP.into()),
        };
        let state = crate::native_client::admin(
            config,
            &format!(
                "/admin/coord/rooms/{}/state",
                crate::coord_tools::segment(room)
            ),
            hyper::Method::GET,
            Value::Null,
            Duration::from_secs(5),
        )
        .await?;
        if json || crate::operator_output::json_requested() {
            print!("{}", crate::operator_views::json_text(&state)?);
        } else if kind == "status" {
            print!("{}", room_status::summary(&state));
            let command = format!(
                "safeyolo --instance-dir {} coord work timeline {}",
                shlex::try_quote(&root.display().to_string())?,
                shlex::try_quote(room)?
            );
            println!(
                "{}",
                crate::cli_spec::template(
                    "timeline_journey",
                    "discover",
                    &[("timeline_command", &command)]
                )
            );
        } else {
            print!("{}", room_status::render(&state));
        }
        return Ok(());
    }
    let result = match arguments {
        [kind, arguments @ ..] if kind == "federation" => federation::run(root, arguments).await?,
        [kind, options @ ..] if kind == "work" && (options.is_empty() || options == ["--help"]) => {
            println!("{}", work_cli::HELP);
            return Ok(());
        }
        [kind, command, arguments @ ..] if kind == "work" && command == "timeline" => {
            return timeline_cli::run(root, arguments).await;
        }
        [kind, command, arguments @ ..] if kind == "work" && command == "watch" => {
            return watch_cli::run(config, arguments).await;
        }
        [kind, arguments @ ..] if kind == "work" => work_cli::run(root, arguments).await?,
        [kind, options @ ..]
            if kind == "records" && (options.is_empty() || options == ["--help"]) =>
        {
            println!("{}", crate::cli_spec::usage::COORD_RECORDS);
            return Ok(());
        }
        [kind, arguments @ ..] if kind == "records" => records_cli::run(root, arguments)?,
        [kind, options @ ..]
            if kind == "signal" && (options.is_empty() || options == ["--help"]) =>
        {
            println!("{}", signals_cli::HELP);
            return Ok(());
        }
        [kind, arguments @ ..] if kind == "signal" => signals_cli::run(root, arguments)?,
        [kind, options @ ..]
            if kind == "inventory" && (options.is_empty() || options == ["--help"]) =>
        {
            println!("{}", inventory::HELP);
            return Ok(());
        }
        [kind, arguments @ ..] if kind == "inventory" => inventory::run(root, arguments)?,
        [kind, options @ ..] if kind == "start" => {
            let mut binary = None;
            let mut client = None;
            let mut monitor = None;
            let mut options = options.iter();
            while let Some(option) = options.next() {
                match option.as_str() {
                    "--binary" => {
                        let value = options.next().ok_or("--binary requires a path")?;
                        if binary.replace(Path::new(value)).is_some() {
                            return Err("duplicate --binary option".into());
                        }
                    }
                    "--client-port" | "--monitor-port" => {
                        let port = options
                            .next()
                            .and_then(|value| value.parse::<u16>().ok())
                            .filter(|p| *p > 0)
                            .ok_or_else(|| {
                                format!("{option} requires a port between 1 and 65535")
                            })?;
                        let selected = if option == "--client-port" {
                            &mut client
                        } else {
                            &mut monitor
                        };
                        if selected.replace(port).is_some() {
                            return Err(format!("duplicate {option} option").into());
                        }
                    }
                    _ => return Err(format!("unknown coord start option: {option}").into()),
                }
            }
            start(root, binary, client, monitor).await?
        }
        [kind] if kind == "stop" => stop(root).await?,
        [kind] if kind == "status" => status(root).await?,
        [room, kind, name] if room == "room" && kind == "create" => create_room(root, name).await?,
        [room, kind] if room == "room" && kind == "list" => {
            bootstrap(root)?;
            let connection = open(root)?;
            let mut statement =
                connection.prepare("SELECT r.room_id,r.name,(SELECT COUNT(*) FROM (SELECT m.principal_kind,m.principal_id FROM memberships m WHERE m.room_id=r.room_id AND m.revoked_at IS NULL GROUP BY m.principal_kind,m.principal_id)) FROM rooms r ORDER BY r.name")?;
            let rows = statement
                .query_map([], |r| {
                    Ok(json!({"room_id":r.get::<_,String>(0)?,"room_name":r.get::<_,String>(1)?,"members":r.get::<_,i64>(2)?}))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            json!({"rooms":rows})
        }
        [kind, room, agent, options @ ..] if matches!(kind.as_str(), "grant" | "revoke") => {
            let mut permissions = Vec::new();
            let mut operation_id = None;
            let mut options = options.iter();
            while let Some(option) = options.next() {
                if option == "--operation-id" {
                    if operation_id.is_some() {
                        return Err("duplicate --operation-id".into());
                    }
                    operation_id = Some(
                        options
                            .next()
                            .ok_or("--operation-id requires a value")?
                            .as_str(),
                    );
                } else if kind == "grant" && !option.starts_with('-') {
                    permissions.push(option.clone());
                } else {
                    return Err(format!("unknown coord {kind} option: {option}").into());
                }
            }
            let mut receipt = grant(
                config,
                room,
                agent,
                &permissions,
                kind == "revoke",
                operation_id,
            )?;
            receipt["room_name"] = json!(room);
            receipt["agent"] = json!(agent);
            receipt
        }
        [help] if help == "--help" => {
            print_help_with_cli("", "", "", "");
            return Ok(());
        }
        _ => return Err(crate::cli_spec::usage::COORD.into()),
    };
    crate::operator_output::coord(&result)?;
    Ok(())
}

pub fn signals_help() -> &'static str {
    signals_cli::HELP
}

pub fn print_help_with_cli(
    coord_help: &str,
    brief_help: &str,
    catch_up_help: &str,
    mattermost_help: &str,
) {
    println!("{LIFECYCLE_HELP}");
    if !coord_help.is_empty() {
        println!("{coord_help}");
    }
    if !brief_help.is_empty() {
        println!("{brief_help}");
    }
    if !catch_up_help.is_empty() {
        println!("{catch_up_help}");
    }
    println!("{}", room_status::HELP);
    println!("{}", crate::factory_proposals::HELP);
    println!("{}", crate::dispatch::request::HELP);
    if !mattermost_help.is_empty() {
        println!("{mattermost_help}");
    }
    println!("{}", federation::HELP);
}

#[cfg(test)]
#[path = "coord_rooms_federation_tests.rs"]
mod federation_tests;
#[cfg(test)]
#[path = "coord_rooms_membership_tests.rs"]
mod membership_tests;
#[cfg(test)]
#[path = "coord_rooms_room_status_tests.rs"]
mod room_status_tests;
#[cfg(test)]
#[path = "coord_rooms_signals_tests.rs"]
mod signal_tests;
#[path = "coord_rooms_work.rs"]
pub mod work;
