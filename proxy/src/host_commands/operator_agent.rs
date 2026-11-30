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
        for (flag, value) in &self.options {
            let key = match *flag {
                "--folder" => "folder",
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
        return Err("Use agent add NAME FOLDER. See agent add --help for options.".into());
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
                cli_spec::template("add", "saved", &[("name", name), ("folder", folder)])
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
    let mut fields = serde_json::to_value(&saved)?;
    fields["launcher_label"] = launcher_label(&launcher).into();
    fields["memory"] = saved
        .memory_mb
        .map_or_else(
            || "4096 MiB (default)".into(),
            |value| format!("{value} MiB"),
        )
        .into();
    fields["default_args"] = if saved.user_default_args.is_empty() {
        "not set".into()
    } else {
        saved.user_default_args.join(" ")
    }
    .into();
    fields["mounts"] = if saved.mounts.is_empty() {
        "none".into()
    } else {
        saved.mounts.join(", ")
    }
    .into();
    println!(
        "{}",
        cli_spec::template("config", "title", &[("name", name)])
    );
    for row in cli_spec::output("config")["columns"].as_array().unwrap() {
        let label = row[0].as_str().unwrap();
        let key = row[1].as_str().unwrap();
        operator_output::field(label, &fields[key]);
    }
    if edit {
        println!("{}", cli_spec::template("config", "activation", &[]));
    }
    Ok(0)
}

pub(super) async fn remove(args: &[String]) -> Result<i32, Error> {
    let input = Inputs::parse("remove", args)?;
    let [name] = input.positional.as_slice() else {
        return Err("Use agent remove NAME. See agent remove --help for options.".into());
    };
    let selected = agent(name)?;
    let mut apply = input.get("--yes").is_some();
    let keep_home = input.get("--keep-home").is_some();
    if !apply {
        let preview = host_lifecycle::remove(&selected, false, keep_home).await?;
        let ready = preview["ok"] == true;
        show_removal(&preview)?;
        if !ready {
            return Ok(1);
        }
        if !operator_output::json_requested()
            && std::io::stdin().is_terminal()
            && std::io::stdout().is_terminal()
        {
            apply = crate::host_launch::input(&cli_spec::template("remove", "prompt", &[]))?
                .is_some_and(|answer| matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes"));
            if !apply {
                println!(
                    "{}",
                    cli_spec::template("remove", "cancelled", &[("name", name)])
                );
                return Ok(0);
            }
        } else {
            return Ok(2);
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
                "remove",
                "removed",
                &[("name", report["agent"].as_str().unwrap_or_default())]
            )
        );
        if report["home_retained"] == true {
            operator_output::field("Private home kept", &report["home"]);
        }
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
    use std::{os::unix::fs::FileTypeExt, time::Duration};

    let mut report = super::diagnostics(selected).await?;
    let command = host_lifecycle::current_instance_command()?;
    let name = host_lifecycle::shell_quote(&selected.name);
    let inspect_status = format!("Inspect the current state: {command} agent status {name}");
    let inspect_launcher = format!("Inspect the saved launcher: {command} agent config {name}");
    let start_agent = format!("Prepare the sandbox and listener: {command} agent start {name}");
    let inspect_proxy = format!("Inspect the proxy: {command} status");
    let inspect_logs = format!("Inspect retained logs: {command} logs --agent {name}");
    let config = crate::native_config::read(&host_platform::config_path());
    let listener = config.as_ref().ok().and_then(|config| {
        config
            .listeners
            .iter()
            .find(|row| row.agent_id == selected.name)
    });
    let address = listener.and_then(|row| row.source_id());
    let socket = report["proxy_attachment"]["socket"].as_str().map(Path::new);
    let running = report["runtime_state"] == "running";
    let transport = report["proxy_attachment"]["state"] == "ready";
    let proxy = report["proxy_state"] == "running";
    let launcher_ready = report["launcher"]["kind"].is_string();
    let message = |id: &str| operator_output::text(&report[id]);
    let mut observed = std::collections::BTreeMap::new();
    observed.insert(
        "agent_config",
        (
            "pass",
            host_agents::policy_path()?.display().to_string(),
            "",
        ),
    );
    observed.insert(
        "supervisor",
        (
            if report["agent_state"] == "unknown" {
                "warn"
            } else {
                "pass"
            },
            message("agent_state"),
            inspect_status.as_str(),
        ),
    );
    observed.insert(
        "launcher",
        (
            if launcher_ready { "pass" } else { "warn" },
            launcher_label(&report["launcher"]),
            inspect_launcher.as_str(),
        ),
    );
    observed.insert(
        "agent_map",
        (
            if listener.is_some() {
                "pass"
            } else if running {
                "fail"
            } else {
                "warn"
            },
            if listener.is_some() {
                "Configured native listener".into()
            } else {
                "No configured listener for this agent".into()
            },
            start_agent.as_str(),
        ),
    );
    observed.insert(
        "attribution",
        match address {
            Some(ip) => ("pass", ip, ""),
            None if listener.is_some() => (
                "fail",
                "Listener has no source IP".into(),
                "Inspect this agent's listener and audit events.",
            ),
            None => ("skip", "No listener to check".into(), ""),
        },
    );
    observed.insert(
        "proxy_socket",
        match socket {
            Some(path)
                if path
                    .symlink_metadata()
                    .is_ok_and(|metadata| metadata.file_type().is_socket()) =>
            {
                ("pass", path.display().to_string(), "")
            }
            Some(path) => (
                "fail",
                format!("{} is missing or is not a Unix socket", path.display()),
                "Inspect the proxy and its current listener.",
            ),
            None => ("skip", "No socket recorded".into(), ""),
        },
    );
    observed.insert(
        "proxy_process",
        (
            if proxy { "pass" } else { "fail" },
            if proxy {
                "Rust proxy running".into()
            } else {
                "Rust proxy not verified running".into()
            },
            inspect_proxy.as_str(),
        ),
    );
    observed.insert(
        "sandbox",
        (
            if running { "pass" } else { "fail" },
            message("runtime_state"),
            inspect_status.as_str(),
        ),
    );
    observed.insert(
        "proxy_transport",
        if transport {
            ("pass", "Connected to the agent Unix socket".into(), "")
        } else if socket.is_some() && proxy {
            (
                "fail",
                "Agent Unix socket did not accept a connection".into(),
                inspect_logs.as_str(),
            )
        } else {
            ("skip", "No available agent proxy listener".into(), "")
        },
    );
    let agent_api = match (config, socket.filter(|_| transport)) {
        (Ok(config), Some(socket)) => {
            let token = config.data_dir().join("agent_token");
            // Probe the same local-only route as the guest helper. Identity comes
            // from the attributed Unix listener, never from a caller header.
            let result = tokio::time::timeout(Duration::from_secs(5), async {
                let request = |path| {
                    crate::native_client::helper_timeout(
                        Some(socket),
                        &token,
                        path,
                        hyper::Method::GET,
                        Value::Null,
                        Duration::from_secs(2),
                    )
                };
                request("/health").await?;
                request("/api/test-context/current").await
            })
            .await;
            match result {
                Ok(Ok(response)) if response["agent"] == selected.name => (
                    "pass",
                    "Agent API ready with verified source attribution".into(),
                    "",
                ),
                Ok(Ok(response)) => (
                    "fail",
                    format!(
                        "Expected {}, got {}",
                        selected.name,
                        operator_output::text(&response["agent"])
                    ),
                    "Inspect the listener's attribution configuration.",
                ),
                Ok(Err(error)) => (
                    "fail",
                    error.to_string(),
                    "Inspect this agent's proxy logs and Agent API token configuration.",
                ),
                Err(_) => (
                    "fail",
                    "Timed out probing the Agent API".into(),
                    "Inspect this agent's proxy logs.",
                ),
            }
        }
        _ => ("skip", "No available agent proxy listener".into(), ""),
    };
    observed.insert("agent_api", agent_api);
    let mut checks = cli_spec::output("diag")["checks"].as_array().unwrap().iter().map(|row| {
        let id = row[0].as_str().unwrap();
        let (status, message, action) = &observed[id];
        json!({"id":id,"name":row[1],"status":status,"message":message,"next_action":(!action.is_empty() && *status != "pass").then_some(action)})
    }).collect::<Vec<_>>();
    #[cfg(target_os = "macos")]
    {
        let shell = &report["shell"];
        let (status, message) = if shell["state"] == "ready" {
            ("pass", "SSH banner received".into())
        } else {
            ("warn", operator_output::text(&shell["error"]))
        };
        checks.insert(
            1,
            json!({"id":"ssh_banner","name":"SSH banner","status":status,"message":message}),
        );
        let helper = &report["private_control"];
        checks.insert(2, json!({"id":"helper","name":"VM helper control","status":if helper["error"].is_null() {"pass"} else {"warn"},"message":helper["error"].as_str().unwrap_or("Helper replied to status") }));
    }
    if hang {
        #[cfg(target_os = "macos")]
        let (status, message) =
            match crate::host_runs::control(&selected.name, json!({"operation":"dump"})).await {
                Ok(value) => {
                    report["hang_dump"] = value;
                    (
                        "pass",
                        "VM helper returned its bounded dump. See --json for details.".to_owned(),
                    )
                }
                Err(error) => ("warn", error.to_string()),
            };
        #[cfg(not(target_os = "macos"))]
        let (status, message) = (
            "warn",
            "The VZ helper control channel is macOS-only.".to_owned(),
        );
        checks.insert(
            1,
            json!({"id":"hang","name":"VM hang dump","status":status,"message":message}),
        );
    }
    let count = |status| {
        checks
            .iter()
            .filter(|check| check["status"] == status)
            .count()
    };
    let (pass, fail, warn, skip) = (count("pass"), count("fail"), count("warn"), count("skip"));
    if operator_output::json_requested() {
        report["checks"] = json!(checks);
        report["summary"] = json!({"pass":pass,"fail":fail,"warn":warn,"skip":skip});
        operator_output::json(&report)?;
    } else {
        println!(
            "{}\n",
            cli_spec::template("diag", "title", &[("name", &selected.name)])
        );
        for check in &checks {
            println!(
                "  {}  {}: {}",
                operator_output::text(&check["status"]).to_uppercase(),
                operator_output::text(&check["name"]),
                operator_output::text(&check["message"])
            );
            if let Some(action) = check["next_action"].as_str() {
                println!("        -> {action}");
            }
        }
        println!(
            "\n  {}",
            cli_spec::template(
                "diag",
                "summary",
                &[
                    ("pass", &pass.to_string()),
                    ("fail", &fail.to_string()),
                    ("warn", &warn.to_string()),
                    ("skip", &skip.to_string())
                ]
            )
        );
    }
    Ok(i32::from(fail != 0))
}
