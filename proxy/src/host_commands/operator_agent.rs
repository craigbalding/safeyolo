use std::{io::IsTerminal, path::Path};

use serde_json::{Value, json};

use super::{agent, host_agents, host_lifecycle, host_platform, run_named_lifecycle};
use crate::{Error, cli_spec, operator_output};

struct Inputs<'a> {
    positional: Vec<&'a str>,
    options: Vec<(&'static str, &'a str)>,
}

impl<'a> Inputs<'a> {
    fn parse(command: &str, arguments: &'a [String]) -> Result<Self, Error> {
        let spec = cli_spec::find(&["agent", command]).expect("registered operator command");
        let mut result = Self {
            positional: Vec::new(),
            options: Vec::new(),
        };
        let mut args = arguments.iter().map(String::as_str);
        while let Some(argument) = args.next() {
            if argument == "--" {
                result.positional.extend(args);
                break;
            }
            if !argument.starts_with('-') || argument == "-" {
                result.positional.push(argument);
                continue;
            }
            let (flag, inline) = argument
                .split_once('=')
                .map_or((argument, None), |(key, value)| (key, Some(value)));
            let option = spec
                .option(flag)
                .ok_or_else(|| format!("Unknown option {flag}. Use agent {command} --help."))?;
            let value = match (option.operand, inline) {
                (Some(_), value) => value
                    .or_else(|| args.next())
                    .ok_or_else(|| format!("{flag} needs a value"))?,
                (None, None) => "true",
                (None, Some(_)) => return Err(format!("{flag} does not take a value").into()),
            };
            result.options.push((option.name(), value));
        }
        Ok(result)
    }

    fn get(&self, flag: &str) -> Option<&'a str> {
        self.options
            .iter()
            .rev()
            .find(|(key, _)| *key == flag)
            .map(|(_, value)| *value)
    }

    fn settings(&self) -> Result<Vec<(String, String)>, Error> {
        // Clear/remove precede add, independent of the order of options in argv.
        let mut settings = Vec::new();
        if self.get("--clear-mounts").is_some() {
            settings.push(("clear_mounts".into(), String::new()));
        }
        settings.extend(
            self.options
                .iter()
                .filter(|(flag, _)| *flag == "--remove-mount")
                .map(|(_, value)| ("remove_mount".into(), (*value).into())),
        );
        if self.get("--clear-disks").is_some() {
            settings.push(("clear_disks".into(), String::new()));
        }
        settings.extend(
            self.options
                .iter()
                .filter(|(flag, _)| *flag == "--remove-disk")
                .map(|(_, value)| ("remove_disk".into(), (*value).into())),
        );
        for (flag, value) in &self.options {
            let key = match *flag {
                "--folder" => "folder",
                "--cpus" => "cpus",
                "--memory" => "memory_mb",
                "--launcher" => "launcher",
                "--host-script" => "host_script",
                "--user-default-args" => {
                    let argv =
                        shlex::split(value).ok_or("Unclosed quote in --user-default-args")?;
                    settings.push(("user_default_args".into(), serde_json::to_string(&argv)?));
                    continue;
                }
                "--mount" | "--add-mount" => "mounts",
                "--disk" | "--add-disk" => "disks",
                "--dangerously-allow-unowned" => "dangerously_allow_unowned",
                "--kfence-sample-interval-ms" => "kfence_sample_interval_ms",
                "--vmcore" => "vmcore",
                "--vmcore-directory" => "vmcore_directory",
                "--vmcore-memory-mb" => "vmcore_memory_mb",
                "--nested-docker" => "nested_docker",
                "--ephemeral" => {
                    settings.push(("rootfs_overlay".into(), "memory".into()));
                    continue;
                }
                _ => continue,
            };
            settings.push((key.into(), (*value).into()));
        }
        Ok(settings)
    }
}

pub(super) async fn add(args: &[String]) -> Result<i32, Error> {
    let input = Inputs::parse("add", args)?;
    let [name, folder] = input.positional.as_slice() else {
        return Err(crate::cli_spec::usage::AGENT_ADD.into());
    };
    let no_run = input.get("--no-run").is_some();
    let sandbox_only = input.get("--sandbox-only").is_some();
    if no_run && sandbox_only {
        return Err("Choose --no-run to save, or --sandbox-only to start only the sandbox.".into());
    }
    if !no_run {
        crate::host_root::refuse_root("start an agent")?;
    }
    let mut settings = input.settings()?;
    settings.push(("folder".into(), (*folder).into()));
    let existing = host_agents::list()?
        .into_iter()
        .find(|agent| agent.name == *name);
    let script = input.get("--host-script");
    let harness = input.get("--harness");
    if script.is_some() && harness.is_some() {
        return Err("Choose --host-script or --harness.".into());
    }
    if let Some(harness) = harness {
        let (script, _) = crate::host_launch::harness_setup(&host_platform::config_dir(), harness)?;
        settings.push((
            "host_script".into(),
            script
                .to_str()
                .ok_or("Host script path must be UTF-8")?
                .into(),
        ));
    }
    let selected = if let Some(current) = existing.filter(|_| input.get("--force").is_none()) {
        let proposed =
            crate::host_boot::workspace(Path::new(folder), current.dangerously_allow_unowned)?;
        if current.folder.as_deref().map(Path::new) != Some(proposed.as_path())
            || settings.len() > 1
        {
            return Err(format!("Agent {name} already exists. Use agent config {name} to inspect it, agent start {name} to use it, or --force to update it.").into());
        }
        current
    } else {
        let create = host_agents::list()?.iter().all(|agent| agent.name != *name);
        host_agents::configure_with_host_state(
            name,
            &settings,
            create,
            None,
            harness.map(|_| false),
        )
        .await?
    };
    let folder = selected.folder.as_deref().unwrap_or(folder);
    if no_run {
        if operator_output::json_requested() {
            operator_output::json(&json!({"state":"saved", "agent":selected}))?;
        } else {
            println!(
                "{}",
                cli_spec::template("agent", "saved", &[("name", name)])
            );
        }
        return Ok(0);
    }
    let mode = sandbox_only
        .then(|| "--sandbox-only".into())
        .into_iter()
        .collect::<Vec<_>>();
    match run_named_lifecycle(&selected, "start", &mode).await {
        Ok(code) => Ok(code),
        Err(error) => {
            let error = error.to_string();
            let command = host_lifecycle::current_instance_command()?;
            let quoted_name = host_lifecycle::shell_quote(name);
            let message = cli_spec::template(
                "add",
                "start_failed",
                &[
                    ("name", name),
                    ("folder", folder),
                    ("error", &error),
                    ("command", &command),
                    ("quoted_name", &quoted_name),
                ],
            );
            if operator_output::json_requested() {
                operator_output::json(
                    &json!({"state":"start_failed", "agent":selected, "error":error,"message":message}),
                )?;
            } else {
                eprintln!("{message}");
            }
            Ok(1)
        }
    }
}

pub(super) fn launcher_label(launcher: &Value) -> String {
    let Some(kind) = launcher["kind"].as_str() else {
        return "unknown".into();
    };
    let value = if matches!(kind, "script" | "manager") {
        launcher["script"].as_str().unwrap_or(kind)
    } else {
        kind
    };
    launcher["source"]
        .as_str()
        .map_or_else(|| value.into(), |source| format!("{value} ({source})"))
}

pub(super) async fn config(args: &[String]) -> Result<i32, Error> {
    let input = Inputs::parse("config", args)?;
    let settings = input.settings()?;
    let default = input.get("--default-launcher");
    let tmux = input.get("--tmux-session");
    let [name] = input.positional.as_slice() else {
        if !input.positional.is_empty() || !settings.is_empty() {
            return Err("Supply one agent name for per-agent settings.".into());
        }
        let defaults = if default.is_some() || tmux.is_some() {
            crate::native_config::set_agent_launcher(default, tmux).await?
        } else {
            crate::native_config::host_settings()?.agent_launcher
        };
        if operator_output::json_requested() {
            operator_output::json(&json!({"host_defaults":defaults}))?;
        } else {
            println!("{}", cli_spec::template("config", "host_title", &[]));
            operator_output::field(
                "Launcher",
                &json!(
                    defaults
                        .default
                        .as_deref()
                        .unwrap_or("tmux-window (built-in)")
                ),
            );
            operator_output::field("Host tmux session", &json!(defaults.tmux_session));
        }
        return Ok(0);
    };
    if default.is_some() || tmux.is_some() {
        return Err("Omit the agent name when changing host launcher defaults.".into());
    }
    let edit = !settings.is_empty() && input.get("--show").is_none();
    let saved = if edit {
        host_agents::configure(name, &settings, false, None).await?
    } else {
        agent(name)?
    };
    let launcher = host_lifecycle::selected_launcher(&saved)?;
    let observed = host_lifecycle::runtime(&saved).await;
    if operator_output::json_requested() {
        operator_output::json(
            &json!({"target":name, "saved_settings":saved,"launcher":launcher,"changed":edit,"effective_configuration":observed.as_ref().map(|value| &value["effective_configuration"]).ok(),"observation_error":observed.err().map(|error| error.to_string())}),
        )?;
        return Ok(0);
    }
    if edit {
        for (key, value) in &settings {
            if key == "cpus" {
                println!(
                    "{}",
                    cli_spec::template(
                        "agent",
                        "cpus_saved",
                        &[
                            ("name", name),
                            (
                                "cpus",
                                &saved.cpus.unwrap_or(host_agents::DEFAULT_CPUS).to_string()
                            )
                        ]
                    )
                );
            } else if key == "memory_mb" {
                println!(
                    "{}",
                    cli_spec::template(
                        "agent",
                        "memory_saved",
                        &[("name", name), ("memory", value)]
                    )
                );
            } else if key.contains("mount") {
                println!(
                    "{}",
                    cli_spec::template("agent", "mount_saved", &[("name", name)])
                );
            } else if key == "disks" {
                println!(
                    "{}",
                    cli_spec::template("agent", "disk_saved", &[("name", name)])
                );
            } else if key == "remove_disk" {
                println!(
                    "{}",
                    cli_spec::template("agent", "disk_removed", &[("name", name)])
                );
            } else if key == "clear_disks" {
                println!(
                    "{}",
                    cli_spec::template("agent", "disks_cleared", &[("name", name)])
                );
            } else {
                println!(
                    "{}",
                    cli_spec::template(
                        "agent",
                        "setting_saved",
                        &[
                            ("name", name),
                            ("setting", &key.replace('_', " ")),
                            ("value", &operator_output::text(&json!(value)))
                        ]
                    )
                );
            }
        }
        return Ok(0);
    }
    let harness = saved
        .host_script
        .as_deref()
        .and_then(|path| Path::new(path).file_name())
        .and_then(|name| name.to_str())
        .map(|name| crate::host_harness::from_script(Path::new(name)).map_or(name, |h| h.label))
        .unwrap_or("not configured");
    let workspace = saved
        .folder
        .as_deref()
        .map(|path| operator_output::path(Path::new(path)))
        .unwrap_or_else(|| "not configured".into());
    let mounts = if saved.mounts.is_empty() {
        "none".into()
    } else {
        saved
            .mounts
            .iter()
            .map(|mount| operator_output::text(&json!(mount)))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let disks = if saved.disks.is_empty() {
        "none".into()
    } else {
        saved
            .disks
            .iter()
            .map(|disk| operator_output::text(&json!(disk)))
            .collect::<Vec<_>>()
            .join(", ")
    };
    println!(
        "{}",
        cli_spec::template(
            "agent",
            "settings",
            &[
                ("name", name),
                ("workspace", &workspace),
                ("harness", harness),
                (
                    "cpus",
                    &saved.cpus.unwrap_or(host_agents::DEFAULT_CPUS).to_string()
                ),
                ("memory", &saved.memory_mb.unwrap_or(4096).to_string()),
                ("mounts", &mounts),
                ("disks", &disks)
            ]
        )
    );

    Ok(0)
}

pub(super) async fn remove(args: &[String]) -> Result<i32, Error> {
    let input = Inputs::parse("remove", args)?;
    let [name] = input.positional.as_slice() else {
        return Err(crate::cli_spec::usage::AGENT_REMOVE.into());
    };
    let selected = agent(name)?;
    let mut apply = input.get("--yes").is_some();
    let keep_home = input.get("--keep-home").is_some();
    if !apply {
        if operator_output::json_requested()
            || !std::io::stdin().is_terminal()
            || !std::io::stdout().is_terminal()
        {
            return Err(cli_spec::UsageError("Removal requires --yes without an interactive terminal. Inspect the selected agent before removing it.".into()).into());
        }
        let preview = host_lifecycle::remove(&selected, false, keep_home).await?;
        if preview["ok"] != true {
            show_removal(&preview)?;
            return Ok(1);
        }
        let workspace = selected
            .folder
            .as_deref()
            .map(|path| operator_output::path(Path::new(path)))
            .unwrap_or_else(|| "not configured".into());
        if preview["has_block_disks"] == true {
            println!("{name}: {}", operator_output::text(&preview["effects"]));
            operator_output::field("Project folder kept", &json!(workspace));
        } else {
            println!(
                "{}",
                cli_spec::template(
                    "agent",
                    if keep_home {
                        "remove_keep_home"
                    } else {
                        "remove"
                    },
                    &[("name", name), ("workspace", &workspace)]
                )
            );
        }
        apply = cli_spec::choose("agent", "remove", &[], None)?.as_deref() == Some("y");
        if !apply {
            println!("{}", cli_spec::template("agent", "kept", &[("name", name)]));
            return Ok(0);
        }
    }
    let report = host_lifecycle::remove(&selected, apply, keep_home).await?;
    show_removal(&report)?;
    Ok(i32::from(report["ok"] != true))
}

fn show_removal(report: &Value) -> Result<(), Error> {
    if operator_output::json_requested() {
        return operator_output::json(report);
    }
    if report["state"] == "removed" {
        println!(
            "{}",
            cli_spec::template(
                "agent",
                if report["has_block_disks"] == true {
                    "removed_with_disks"
                } else {
                    "removed"
                },
                &[
                    ("name", report["agent"].as_str().unwrap_or_default()),
                    (
                        "home_state",
                        if report["home_retained"] == true {
                            "kept"
                        } else {
                            "removed"
                        }
                    ),
                    (
                        "disks_state",
                        if report["disks_retained"] == true {
                            "kept"
                        } else {
                            "removed"
                        }
                    )
                ]
            )
        );
    } else {
        operator_output::field("Instance", &report["root"]);
        operator_output::field("Agent", &report["agent"]);
        operator_output::field("Effect", &report["effects"]);
        operator_output::field("Private home", &report["home"]);
        operator_output::field("Project folder kept", &report["workspace_retained"]);
        operator_output::field("Error", &report["error"]);
        operator_output::field("Next action", &report["recovery"]);
    }
    Ok(())
}

pub(super) async fn diag(selected: &host_agents::Agent, hang: bool) -> Result<i32, Error> {
    let mut report = super::diagnostics(selected).await?;
    if hang {
        #[cfg(target_os = "macos")]
        {
            report["hang_dump"] =
                crate::host_runs::control(&selected.name, serde_json::json!({"operation":"dump"}))
                    .await?;
        }
        #[cfg(not(target_os = "macos"))]
        {
            report["hang_dump"] = serde_json::json!({"state":"unavailable", "reason":"The VZ helper control channel is macOS-only."});
        }
    }
    super::print(&report)?;
    Ok(0)
}
