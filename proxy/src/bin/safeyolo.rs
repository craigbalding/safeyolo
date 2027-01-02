//! Installed operator commands use the native policy library and Admin API.

use std::{
    ffi::OsString,
    io::{IsTerminal, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use hyper::Method;
use safeyolo_proxy::{
    Error,
    native_client::{admin, send_json},
    native_config,
    policy::Policy,
    test_context::{self, Context},
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

#[path = "safeyolo/credential_commands.rs"]
mod credential_commands;
#[path = "safeyolo/handlers.rs"]
mod handlers;
use safeyolo_operator_output::help;
#[cfg(target_os = "linux")]
#[path = "safeyolo/share_launcher.rs"]
mod share_launcher;
use handlers::Owner;
use safeyolo_proxy::cli_spec::Handler;

fn policy_directory(config: &Path) -> Result<PathBuf, Error> {
    if config.exists() {
        let selected = native_config::read(config)?;
        if let Some(directory) = selected.policy_file.as_deref().and_then(Path::parent) {
            return Ok(directory.to_owned());
        }
    }
    Ok(config
        .parent()
        .ok_or("configuration has no policy directory")?
        .to_owned())
}

fn check(path: &Path, root: &Path) -> Result<(), Error> {
    // The shared loader compiles the policy without evaluating a request or
    // persisting expiry changes. It therefore does not spend a live quota.
    Policy::from_native_candidate(path, root)?;
    if safeyolo_proxy::operator_output::json_requested() {
        safeyolo_proxy::operator_output::json(&json!({"valid":true,"policy_file":path}))?;
    } else {
        println!(
            "{}",
            safeyolo_proxy::cli_spec::template(
                "policy",
                "valid",
                &[("path", &path.display().to_string())]
            )
        );
    }
    Ok(())
}

fn initialize(root: &Path, config: &Path) -> Result<(), Error> {
    if config
        .extension()
        .is_none_or(|extension| extension != "toml")
    {
        return Err("configuration requires a TOML file".into());
    }
    if config.exists() || root.join("policy.toml").exists() {
        return Err("instance already has configuration; choose a fresh instance directory".into());
    }
    std::fs::create_dir_all(root.join("data"))?;
    std::fs::create_dir_all(root.join("logs"))?;
    std::fs::create_dir_all(root.join("certs"))?;
    let write_new = |name: &str, source: &str| -> Result<(), Error> {
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(root.join(name))?;
        file.write_all(source.as_bytes())?;
        file.sync_all()?;
        Ok(())
    };
    write_new(
        "data/admin_token",
        &format!(
            "{}{}\n",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        ),
    )?;
    write_new(
        "data/agent_token",
        &format!(
            "{}{}\n",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        ),
    )?;
    write_new(
        "policy.toml",
        include_str!("../../config/native/policy.toml"),
    )?;
    write_new(
        "data/instance_id",
        &format!("sy-{}\n", uuid::Uuid::new_v4().simple()),
    )?;
    let (private, public) = safeyolo_proxy::tls::CertificateAuthority::create()?;
    write_new("certs/mitmproxy-ca.pem", &private)?;
    write_new("certs/mitmproxy-ca-cert.pem", &public)?;
    // The public certificate is mounted into guest trust and read by users
    // such as _apt. Set its mode explicitly even under a restrictive umask.
    std::fs::set_permissions(
        root.join("certs/mitmproxy-ca-cert.pem"),
        std::fs::Permissions::from_mode(0o644),
    )?;
    write_new(
        config
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("config has no filename")?,
        &format!(
            "{}\ntls_ca_file = \"certs/mitmproxy-ca.pem\"\n",
            include_str!("../../config/native/config.toml")
        ),
    )?;
    std::fs::create_dir_all(root.join("builtin-services"))?;
    std::fs::create_dir_all(root.join("services"))?;
    for (name, source) in [
        (
            "builtin-services/gmail.yaml",
            include_str!("../../../cli/src/safeyolo/services/gmail.yaml"),
        ),
        (
            "builtin-services/slack.yaml",
            include_str!("../../../cli/src/safeyolo/services/slack.yaml"),
        ),
        (
            "builtin-services/github-git.yaml",
            include_str!("../../../cli/src/safeyolo/services/github-git.yaml"),
        ),
        (
            "builtin-services/minifuse.yaml",
            include_str!("../../../cli/src/safeyolo/services/minifuse.yaml"),
        ),
        (
            "builtin-services/codex.yaml",
            include_str!("../../../cli/src/safeyolo/services/codex.yaml"),
        ),
        (
            "builtin-services/claude.yaml",
            include_str!("../../../cli/src/safeyolo/services/claude.yaml"),
        ),
    ] {
        write_new(name, source)?;
    }
    if safeyolo_proxy::operator_output::json_requested() {
        safeyolo_proxy::operator_output::json(
            &json!({"initialized":true,"root":root,"config":config}),
        )?;
    } else {
        println!("Initialized SafeYolo instance: {}", root.display());
    }
    Ok(())
}

async fn context_command(arguments: &[String]) -> Result<(), Error> {
    let mut pairs = Vec::new();
    let mut header = false;
    let mut write = None;
    let mut socket = None;
    let mut token_file = None;
    let mut ttl = None;
    let operation = arguments
        .first()
        .filter(|value| matches!(value.as_str(), "declare" | "current" | "clear"))
        .map(String::as_str);
    let mut arguments = arguments[usize::from(operation.is_some())..].iter();
    while let Some(argument) = arguments.next() {
        if argument == "--header" {
            header = true;
            continue;
        }
        let value = arguments
            .next()
            .ok_or_else(|| format!("{argument} requires a value"))?;
        match argument.as_str() {
            "--write" => write = Some(PathBuf::from(value)),
            "--socket" => socket = Some(PathBuf::from(value)),
            "--token-file" => token_file = Some(PathBuf::from(value)),
            "--ttl" => ttl = Some(value.parse::<u64>()?),
            "--field" => {
                let (key, value) = value.split_once('=').ok_or("--field requires KEY=VALUE")?;
                if test_context::CANONICAL_KEYS.contains(&key) {
                    return Err(format!("use --{key} for a named context field").into());
                }
                pairs.push((key.to_owned(), value.to_owned()));
            }
            key if key
                .strip_prefix("--")
                .is_some_and(|key| test_context::CANONICAL_KEYS.contains(&key)) =>
            {
                pairs.push((key[2..].to_owned(), value.to_owned()));
            }
            _ => return Err(format!("unknown test-context option: {argument}").into()),
        }
    }
    if let Some(operation) = operation {
        if header || write.is_some() {
            return Err("--header and --write are formatter options".into());
        }
        let socket = socket.ok_or("--socket is required for declared context")?;
        let token = Zeroizing::new(std::fs::read_to_string(
            token_file.ok_or("--token-file is required for declared context")?,
        )?);
        let body = if operation == "declare" {
            let context = Context::from_pairs(pairs)?;
            let mut body = json!({"context": context.format()});
            if let Some(ttl) = ttl {
                body["ttl"] = json!(ttl);
            }
            body
        } else {
            if !pairs.is_empty() || ttl.is_some() {
                return Err("context fields and --ttl require declare".into());
            }
            Value::Null
        };
        let method = match operation {
            "declare" => Method::POST,
            "clear" => Method::DELETE,
            _ => Method::GET,
        };
        let socket = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::UnixStream::connect(socket),
        )
        .await??;
        let response = send_json(
            socket,
            "_safeyolo.proxy.internal",
            "/api/test-context/current",
            token.trim(),
            method,
            body,
            Duration::from_secs(5),
        )
        .await?;
        println!("{}", serde_json::to_string_pretty(&response)?);
    } else {
        if socket.is_some() || token_file.is_some() || ttl.is_some() {
            return Err("--socket, --token-file and --ttl require declare/current/clear".into());
        }
        let context = Context::from_pairs(pairs)?;
        if let Some(path) = write {
            test_context::atomic_write(&path, &context)?;
        }
        println!(
            "{}",
            if header {
                context.header_line()
            } else {
                context.format()
            }
        );
    }
    Ok(())
}

fn take_global_flags(arguments: &mut Vec<OsString>, json: &mut bool) {
    // Stop at the command or an option with a value. Its arguments, including
    // literal flag names and everything after `--`, belong to that parser.
    while let Some(argument) = arguments.first() {
        if argument == safeyolo_proxy::host_root::FLAG {
            safeyolo_proxy::host_root::allow_by_flag();
        } else if argument == "--json" {
            *json = true;
        } else {
            break;
        }
        arguments.remove(0);
    }
}

fn installed_instance(executable: &Path) -> Option<PathBuf> {
    executable
        .ancestors()
        .skip(1)
        .find(|directory| {
            directory.join("bin/safeyolo").is_file()
                && (directory.join("config.toml").is_file()
                    || directory.join("data/instance_id").is_file()
                    || directory.join("data").is_dir() && directory.join("package-info").is_file())
        })
        .map(Path::to_path_buf)
}

async fn run() -> Result<(), Error> {
    let mut arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    let mut json = false;
    take_global_flags(&mut arguments, &mut json);
    let upgrade_command = std::env::args_os().next().is_some_and(|path| {
        Path::new(&path)
            .file_name()
            .is_some_and(|name| name == "safeyolo-upgrade")
    });
    let explicit_config = arguments.first().is_some_and(|value| value == "--config");
    let explicit_root = arguments
        .first()
        .is_some_and(|value| value == "--instance-dir");
    let selected = if explicit_config || explicit_root {
        if arguments.len() < 2 {
            return Err(
                "--instance-dir requires a directory; --config requires a TOML file".into(),
            );
        }
        let selected = PathBuf::from(arguments.remove(1));
        arguments.remove(0);
        Some(selected)
    } else {
        std::env::var_os("SAFEYOLO_NATIVE_CONFIG_PATH")
            .map(PathBuf::from)
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "toml")
            })
    };
    take_global_flags(&mut arguments, &mut json);
    if upgrade_command && !matches!(arguments.as_slice(), [flag] if flag == "--version") {
        arguments.insert(0, "upgrade".into());
    }
    if help::show(&arguments)? {
        return Ok(());
    }
    if matches!(arguments.as_slice(), [flag] if flag == "--version") {
        println!(
            "safeyolo {} commit={} profile={}",
            env!("CARGO_PKG_VERSION"),
            env!("SAFEYOLO_BUILD_REVISION"),
            env!("SAFEYOLO_BUILD_PROFILE")
        );
        return Ok(());
    }
    let words: Vec<_> = arguments
        .iter()
        .take_while(|arg| *arg != "--")
        .map(|arg| arg.to_string_lossy())
        .collect();
    let (command, path_len) = safeyolo_proxy::cli_spec::resolve(&words).ok_or_else(|| {
        safeyolo_proxy::cli_spec::UsageError(help::usage_error(
            &words.iter().map(AsRef::as_ref).collect::<Vec<_>>(),
        ))
    })?;
    let owner = handlers::owner(command.handler);
    let (operands, json) = command.parse(&arguments[path_len..], json)?;
    safeyolo_proxy::operator_output::set_json_requested(json);
    let arguments = command
        .path
        .split_whitespace()
        .map(OsString::from)
        .chain(operands)
        .collect::<Vec<_>>();
    let root = if explicit_root {
        selected.clone().unwrap()
    } else if selected.is_some() {
        selected
            .as_ref()
            .unwrap()
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_owned()
    } else {
        std::env::var_os("SAFEYOLO_CONFIG_DIR")
            .or_else(|| std::env::var_os("SAFEYOLO_HOME"))
            .map(PathBuf::from)
            .or_else(|| {
                std::env::current_exe()
                    .ok()
                    .and_then(|path| installed_instance(&path))
            })
            .or_else(|| {
                upgrade_command
                    .then(|| {
                        std::env::current_exe()
                            .ok()?
                            .canonicalize()
                            .ok()?
                            .ancestors()
                            .nth(3)
                            .map(Path::to_path_buf)
                    })
                    .flatten()
            })
            .unwrap_or_else(|| {
                PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".safeyolo")
            })
    };
    let config = if let Some(selected) = selected.filter(|_| !explicit_root) {
        selected
    } else {
        root.join("config.toml")
    };
    // Path-taking owners retain original Unix filename bytes.
    let text_args = || -> Result<Vec<String>, Error> {
        arguments
            .iter()
            .map(|arg| {
                arg.to_str()
                    .map(str::to_owned)
                    .ok_or_else(|| "command arguments must be UTF-8 text".into())
            })
            .collect()
    };
    match owner {
        Owner::Instance => {
            exit_status(safeyolo_host_lifecycle::instance::run(&root, &arguments[1..]).await?)
        }
        Owner::Guest => safeyolo_host::run_guest(&root, &arguments[1..]).await,
        Owner::Upgrade => safeyolo_host::upgrade_components(&root, &arguments[1..]).await,
        Owner::Proposals => {
            safeyolo_coord_runtime::factory_proposals::run_operator(&config, &arguments[1..]).await
        }
        Owner::HostPackage => match &arguments[1..] {
            [operation, archive] if operation == "gunzip" => {
                safeyolo_host_lifecycle::host_package::gunzip(Path::new(archive))
            }
            [operation, input, first_flag, first, second_flag, second] if operation == "gunzip" => {
                let (archive, expected) = if first_flag == "--save" && second_flag == "--sha256" {
                    (first, second)
                } else if first_flag == "--sha256" && second_flag == "--save" {
                    (second, first)
                } else {
                    return Err(safeyolo_host_lifecycle::host_package::HELP.into());
                };
                safeyolo_host_lifecycle::host_package::save_gunzip(
                    Path::new(input),
                    Path::new(archive),
                    expected
                        .to_str()
                        .ok_or("host archive SHA-256 must be text")?,
                )
            }
            _ => Err(safeyolo_host_lifecycle::host_package::HELP.into()),
        },
        Owner::Cli => {
            match command.handler {
                Handler::CliSpec => print!("{}", safeyolo_proxy::cli_spec::source()),
                Handler::CliReference => print!("{}", safeyolo_proxy::cli_spec::reference()),
                Handler::CliRust => print!("{}", safeyolo_proxy::cli_spec::generated_rust()),
                Handler::CliInstallHandoff => println!(
                    "{}",
                    safeyolo_proxy::cli_spec::template(
                        "installer",
                        "installed",
                        &[
                            ("root", &safeyolo_proxy::operator_output::path(&root)),
                            (
                                "command",
                                &safeyolo_proxy::operator_output::instance_command(&config)?
                            )
                        ]
                    )
                ),
                _ => return Err(safeyolo_proxy::cli_spec::usage::CLI.into()),
            }
            Ok(())
        }
        Owner::Project => {
            exit_status(safeyolo_coord_runtime::project::run(&config, &text_args()?[1..]).await?)
        }
        Owner::Host | Owner::Operator | Owner::Watch => {
            let arguments = text_args()?;
            let result = match owner {
                Owner::Host => safeyolo_cli_commands::run_host(&config, &arguments).await,
                Owner::Operator => {
                    safeyolo_cli_commands::operator_commands::run(&config, &arguments)
                        .await
                        .map(|()| 0)
                }
                Owner::Watch => {
                    safeyolo_cli_commands::coord_operator::watch(&config, &arguments[1..])
                        .await
                        .map(|()| 0)
                }
                _ => unreachable!(),
            };
            let code = match result {
                Ok(code) => code,
                Err(error) => {
                    if safeyolo_proxy::operator_output::json_requested() {
                        safeyolo_proxy::operator_output::json(&json!({
                            "command": command.path,
                            "ok": false,
                            "error": error.to_string(),
                        }))?;
                    }
                    return Err(error);
                }
            };
            exit_status(code)
        }
        Owner::Codex => safeyolo_host_lifecycle::codex_package::run(&text_args()?[1..]).await,
        Owner::LinuxHost => safeyolo_host_lifecycle::linux_host::run(&root, &text_args()?[1..]),
        Owner::Tls => safeyolo_cli_commands::tls_commands::run(&config, &text_args()?[1..]).await,
        Owner::Jobs => {
            exit_status(safeyolo_jobs_signals::jobs::command(&config, &text_args()?[1..]).await?)
        }
        Owner::Demo => safeyolo_cli_commands::demo::run(&config, &text_args()?[1..]).await,
        Owner::Lab => {
            exit_status(safeyolo_cli_commands::lab::run(config, &text_args()?[1..]).await?)
        }
        Owner::Factory => safeyolo_coord_runtime::factory::run(&config, &text_args()?[1..]).await,
        Owner::Dispatch => safeyolo_proxy::dispatch::run(&text_args()?[1..]),
        Owner::Credentials => credential_commands::credentials(&config, &text_args()?[1..]).await,
        Owner::Services => credential_commands::services(&config, &text_args()?[1..]).await,
        Owner::Context => context_command(&text_args()?[1..]).await,
        Owner::Coord => safeyolo_cli_commands::run_coord(&config, &text_args()?[1..]).await,
        Owner::Signals => {
            safeyolo_jobs_signals::signals::command(&policy_directory(&config)?, &text_args()?[1..])
                .await
        }
        Owner::Feeds => {
            let directory = if matches!(
                command.handler,
                Handler::PolicyFeedsExampleHagezi | Handler::PolicyFeedsExampleStevenblack
            ) {
                config.parent().unwrap_or(Path::new(".")).to_owned()
            } else {
                policy_directory(&config)?
            };
            safeyolo_jobs_signals::policy_feeds::command(&directory, &text_args()?[2..]).await
        }
        Owner::Builtin => builtin(command, &root, &config, &text_args()?[path_len..]).await,
    }
}

fn exit_status(code: i32) -> Result<(), Error> {
    if code != 0 {
        std::process::exit(code);
    }
    Ok(())
}

async fn builtin(
    command: &safeyolo_proxy::cli_spec::Command,
    root: &Path,
    config: &Path,
    arguments: &[String],
) -> Result<(), Error> {
    match (command.handler, arguments) {
        (Handler::SshProxy, [host, port]) => {
            safeyolo_proxy::ssh_proxy::run(host, port.parse()?).await
        }
        (Handler::Init, []) => {
            safeyolo_proxy::host_root::refuse_root("create an instance")?;
            initialize(root, config)
        }
        (Handler::PolicyCapabilities, []) => safeyolo_proxy::policy::capabilities::print(
            safeyolo_proxy::operator_output::json_requested(),
        ),
        (Handler::PolicySetup, rest) => {
            safeyolo_host_lifecycle::policy_setup::command(config, rest)
                .await
                .map(|_| ())
        }
        (Handler::PolicyCheck, [path]) => check(Path::new(path), &policy_directory(config)?),
        (Handler::PolicyAssess, args) => {
            let mut positional = Vec::new();
            let mut show_details = false;
            let mut show_diff = false;
            let mut after_double_dash = false;
            for arg in args {
                if !after_double_dash && arg == "--" {
                    after_double_dash = true;
                    continue;
                }
                if !after_double_dash {
                    match arg.as_str() {
                        "--details" => {
                            show_details = true;
                            continue;
                        }
                        "--diff" => {
                            show_diff = true;
                            continue;
                        }
                        other if other.starts_with('-') => {
                            return Err(format!("unknown option for policy assess: {other}").into());
                        }
                        _ => {}
                    }
                }
                positional.push(arg.as_str());
            }
            let [snapshot, path] = positional.as_slice() else {
                return Err("policy assess requires SNAPSHOT_REQUEST_ID FILE".into());
            };
            let source = zeroize::Zeroizing::new(std::fs::read_to_string(path)?);
            let definitions = safeyolo_proxy::policy::capabilities::discover();
            let result = admin(
                config,
                "/admin/policy/assess",
                Method::POST,
                json!({"snapshot_request_id":snapshot,"source":source.as_str(),"definition_version":definitions["definition_version"]}),
                Duration::from_secs(60),
            )
            .await?;
            if safeyolo_proxy::operator_output::json_requested() {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
                safeyolo_proxy::operator_views::present_policy_assessment(
                    &result,
                    "Policy candidate assessment",
                    None,
                    show_details,
                    show_diff,
                    interactive,
                )?;
            }
            Ok(())
        }
        (Handler::PolicyRestore, args) => {
            let mut positional = Vec::new();
            let mut operation: Option<&str> = None;
            let mut show_details = false;
            let mut show_diff = false;
            let mut after_double_dash = false;
            let mut i = 0;
            while i < args.len() {
                let arg = args[i].as_str();
                if !after_double_dash && arg == "--" {
                    after_double_dash = true;
                    i += 1;
                    continue;
                }
                if !after_double_dash {
                    match arg {
                        "--operation-id" => {
                            let Some(val) = args.get(i + 1).map(String::as_str) else {
                                return Err("--operation-id requires a req-ID value".into());
                            };
                            operation = Some(val);
                            i += 2;
                            continue;
                        }
                        "--details" => {
                            show_details = true;
                            i += 1;
                            continue;
                        }
                        "--diff" => {
                            show_diff = true;
                            i += 1;
                            continue;
                        }
                        other if other.starts_with('-') => {
                            return Err(
                                format!("unknown option for policy restore: {other}").into()
                            );
                        }
                        _ => {}
                    }
                }
                positional.push(arg);
                i += 1;
            }
            let ([approval], Some(operation)) = (positional.as_slice(), operation) else {
                return Err("policy restore requires APPROVAL_ID --operation-id req-ID".into());
            };
            let result = admin(
                config,
                "/admin/policy/restore",
                Method::POST,
                json!({"approval_id":approval,"operation_id":operation}),
                Duration::from_secs(60),
            )
            .await?;
            if safeyolo_proxy::operator_output::json_requested() {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                let id = result["approval_id"].as_str().unwrap_or("unavailable");
                let status_str = result["status"].as_str().unwrap_or("unknown");
                if result["assessment"].is_object() {
                    let interactive =
                        std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
                    let status_override = match status_str {
                        "pending" => None,
                        "approved" => {
                            Some(safeyolo_proxy::decision_record::DecisionStatus::Approved)
                        }
                        "rejected" => {
                            Some(safeyolo_proxy::decision_record::DecisionStatus::Rejected)
                        }
                        "superseded" => {
                            Some(safeyolo_proxy::decision_record::DecisionStatus::Superseded)
                        }
                        "expired" => {
                            Some(safeyolo_proxy::decision_record::DecisionStatus::Expired {
                                ended_at: result["expires_at"]
                                    .as_str()
                                    .unwrap_or("expired")
                                    .to_owned(),
                            })
                        }
                        "stale" => Some(safeyolo_proxy::decision_record::DecisionStatus::Stale {
                            reason: "Policy changed since snapshot".into(),
                        }),
                        other => Some(safeyolo_proxy::decision_record::DecisionStatus::Stale {
                            reason: format!("Status: {other}"),
                        }),
                    };
                    safeyolo_proxy::operator_views::present_policy_assessment(
                        &result["assessment"],
                        "Policy restore assessment",
                        status_override,
                        show_details,
                        show_diff,
                        interactive,
                    )?;
                } else {
                    println!("Policy restore assessment ({status_str})");
                    if let Some(note) = result["review_content"].as_str() {
                        println!("  {}", safeyolo_proxy::operator_views::safe(note));
                    }
                }
                if status_str == "pending" {
                    println!(
                        "\nRestore prepared: {id}. Review and decide through safeyolo approvals show {id}."
                    );
                } else {
                    println!(
                        "\nRestore {id} status: {status_str}. Inspect with safeyolo approvals show {id}."
                    );
                }
            }
            Ok(())
        }
        (Handler::PolicyEvaluate, [path, request]) => {
            let policy =
                Policy::from_native_candidate(Path::new(path), &policy_directory(config)?)?;
            let candidate: safeyolo_proxy::policy::checks::Candidate =
                serde_json::from_slice(&std::fs::read(request)?)?;
            let result = policy.evaluate_candidate(&candidate.request()).await?;
            safeyolo_proxy::operator_output::policy(
                &json!({"policy_file":path,"request_file":request,"result":result}),
            )?;
            Ok(())
        }
        (Handler::ConfigCheck, [path]) => {
            native_config::read(Path::new(path))?;
            if safeyolo_proxy::operator_output::json_requested() {
                safeyolo_proxy::operator_output::json(&json!({"valid":true,"config":path}))?;
            } else {
                println!(
                    "{}",
                    safeyolo_proxy::cli_spec::template("policy", "config_valid", &[("path", path)])
                );
            }
            Ok(())
        }
        (Handler::GuestCommandStage, [home, share, assets, context]) => {
            let context = serde_json::from_slice(&std::fs::read(context)?)?;
            let result = safeyolo_proxy::guest_commands::stage(
                Path::new(home),
                Path::new(share),
                Path::new(assets),
                context,
            )?;
            println!("{}", serde_json::to_string_pretty(&result)?);
            Ok(())
        }
        (Handler::PolicyShow, []) => {
            let result = admin(
                config,
                "/admin/policy/baseline",
                Method::GET,
                Value::Null,
                Duration::from_secs(5),
            )
            .await
            .or_else(|error| {
                safeyolo_proxy::operator_output::saved_policy(config, &error.to_string())
            })?;
            safeyolo_proxy::operator_output::policy(&result)?;
            Ok(())
        }
        (Handler::PolicyApply, [path]) => {
            Policy::from_native_candidate(Path::new(path), &policy_directory(config)?)?;
            let source = Policy::read_native_candidate(Path::new(path))?;
            match admin(config, "/admin/policy/baseline", Method::PUT, json!({"source":source.as_str()}), Duration::from_secs(5)).await {
                Ok(result) if result["status"] == "active" => {
                    if safeyolo_proxy::operator_output::json_requested() { safeyolo_proxy::operator_output::json(&result)?; }
                    else { println!("{}", safeyolo_proxy::cli_spec::template("policy", "active", &[])); }
                    Ok(())
                }
                Ok(_) => Err("Admin API did not confirm activation; run policy show to inspect saved and active state".into()),
                Err(error) => {
                    eprintln!("Policy apply failed: {error}");
                    match admin(config, "/admin/policy/baseline", Method::GET, Value::Null, Duration::from_secs(5)).await {
                        Ok(status) => {
                            eprintln!("Policy status: {}; saved source matches active: {}", status["status"], status["saved_matches_active"]);
                            if let Some(repair) = status.get("repair").and_then(Value::as_str) { eprintln!("{repair}"); }
                        }
                        Err(error) => eprintln!("Cannot read active policy: {error}. Restore the Admin API connection, then run policy show."),
                    }
                    Err("policy was not confirmed active".into())
                }
            }
        }
        _ => Err(safeyolo_proxy::cli_spec::UsageError(command.usage()).into()),
    }
}

fn main() {
    safeyolo_proxy::set_build_revision(env!("SAFEYOLO_BUILD_REVISION"));
    safeyolo_proxy::set_definition_version(env!("SAFEYOLO_DEFINITION_VERSION"));
    // The per-share waiter inherits only the mount launch descriptors. Run it
    // before creating any async worker threads or opening an instance.
    #[cfg(target_os = "linux")]
    {
        let mut args = std::env::args_os().skip(1);
        if args.next().as_deref() == Some(std::ffi::OsStr::new("--wait-share-gofer")) {
            if let Err(error) = share_launcher::watch(args) {
                eprintln!("share launcher observation failed: {error}");
                std::process::exit(1);
            }
            return;
        }
    }
    operator_main();
}

#[tokio::main]
async fn operator_main() {
    safeyolo_operator_output::install();
    safeyolo_proxy_app::install_hooks();
    if let Err(error) = run().await {
        if error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::Interrupted)
        {
            std::process::exit(130);
        }
        eprintln!("{error}");
        std::process::exit(
            if error
                .downcast_ref::<safeyolo_proxy::cli_spec::UsageError>()
                .is_some()
            {
                2
            } else {
                1
            },
        );
    }
}
