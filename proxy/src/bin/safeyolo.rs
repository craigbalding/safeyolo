//! Installed operator commands use the native policy library and Admin API.

use std::{
    ffi::OsString,
    io::Write,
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
#[path = "safeyolo/help.rs"]
mod help;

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
    if arguments == ["--help"] {
        println!(
            "safeyolo test-context --run ID --agent NAME [--role VALUE] [--suite VALUE] [--subject VALUE] [--step VALUE] [--test VALUE] [--intent VALUE] [--expect VALUE] [--field KEY=VALUE] [--header] [--write FILE]\nsafeyolo test-context declare --socket SOCKET --token-file FILE --run ID --agent NAME [--ttl SECONDS]\nsafeyolo test-context current|clear --socket SOCKET --token-file FILE\n\nrun and agent are required annotations. The trusted listener owns identity.\nFields use [A-Za-z0-9_.:-], at most 20 pairs, with no duplicates.\n--write atomically replaces a watched file. Declare uses an Agent API token; the policy controls injection and maximum TTL (default 900 seconds)."
        );
        return Ok(());
    }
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

fn take_global_flags(arguments: &mut Vec<OsString>) {
    // Stop at the command or an option with a value. Its arguments, including
    // literal flag names and everything after `--`, belong to that parser.
    while let Some(argument) = arguments.first() {
        if argument == safeyolo_proxy::host_root::FLAG {
            safeyolo_proxy::host_root::allow_by_flag();
        } else if argument != "--json" {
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
    take_global_flags(&mut arguments);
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
    // A global output option lets automation select structured output even
    // where a leaf command has no other options. Existing leaf --json remains
    // accepted by its owner. Neither form changes terminal interaction.
    take_global_flags(&mut arguments);
    if !upgrade_command && help::show(&arguments) {
        return Ok(());
    }
    if arguments.first().is_some_and(|value| value == "instance") {
        let code = safeyolo_proxy::instance::run(&root, &arguments[1..]).await?;
        if code != 0 {
            std::process::exit(code);
        }
        return Ok(());
    }
    // Proposal file options retain Unix filename bytes through the shared
    // parser, as do the native guest CLI's existing path-taking commands.
    if upgrade_command && !matches!(arguments.as_slice(), [version] if version == "--version") {
        return safeyolo_proxy::guest_acquisition::upgrade_components(&root, &arguments).await;
    }
    if arguments.first().is_some_and(|value| value == "upgrade") {
        return safeyolo_proxy::guest_acquisition::upgrade_components(&root, &arguments[1..]).await;
    }
    if arguments.first().is_some_and(|value| value == "guest") {
        return safeyolo_proxy::guest_acquisition::run(&root, &arguments[1..]).await;
    }
    if arguments
        .first()
        .is_some_and(|value| value == "host-package")
    {
        return match &arguments[1..] {
            [help] if help == "--help" => {
                println!("{}", safeyolo_proxy::host_package::HELP);
                Ok(())
            }
            [operation, archive] if operation == "gunzip" => {
                safeyolo_proxy::host_package::gunzip(Path::new(archive))
            }
            [operation, input, save, archive, checksum, expected]
                if operation == "gunzip" && save == "--save" && checksum == "--sha256" =>
            {
                safeyolo_proxy::host_package::save_gunzip(
                    Path::new(input),
                    Path::new(archive),
                    expected
                        .to_str()
                        .ok_or("host archive SHA-256 must be text")?,
                )
            }
            _ => Err(safeyolo_proxy::host_package::HELP.into()),
        };
    }
    if matches!(arguments.as_slice(), [coord, kind, ..] if coord == "coord" && (kind == "completion-notes" || kind == "proposals"))
    {
        return safeyolo_proxy::factory_proposals::run_operator(&config, &arguments[1..]).await;
    }
    let mut arguments: Vec<String> = arguments
        .into_iter()
        .map(|argument| {
            argument
                .into_string()
                .map_err(|_| "command arguments must be UTF-8 text")
        })
        .collect::<Result<_, _>>()?;
    if let [group, action] = arguments.as_slice()
        && group == "cli"
    {
        match action.as_str() {
            "spec" => print!("{}", safeyolo_proxy::cli_spec::source()),
            "reference" => print!("{}", safeyolo_proxy::cli_spec::reference()),
            "rust" => print!("{}", safeyolo_proxy::cli_spec::generated_rust()),
            "install-handoff" => println!(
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
            _ => return Err("use safeyolo cli spec, cli reference, or cli rust".into()),
        }
        return Ok(());
    }
    let mut formal_arguments = safeyolo_proxy::operator_output::without_json(&arguments);
    if formal_arguments
        .first()
        .is_some_and(|argument| argument == "project")
    {
        let code = safeyolo_proxy::project::run(&config, &formal_arguments[1..]).await?;
        if code != 0 {
            std::process::exit(code);
        }
        return Ok(());
    }
    if let Some(command) = safeyolo_proxy::cli_spec::find(&formal_arguments)
        && command.route != safeyolo_proxy::cli_spec::Route::Native
    {
        use safeyolo_proxy::cli_spec::Route;

        // The native diagnostic spelling retains its original observation
        // receipt and exit semantics for existing scripts.
        if !matches!(formal_arguments.as_slice(), [group, verb, ..] if group == "agent" && verb == "diagnostics")
        {
            for (argument, word) in formal_arguments
                .iter_mut()
                .zip(command.path.split_whitespace())
            {
                if argument != word {
                    *argument = word.into();
                }
            }
        }
        let result = match command.route {
            Route::Host => safeyolo_proxy::host_commands::run(config, &formal_arguments).await,
            Route::Operator => safeyolo_proxy::operator_commands::run(&config, &formal_arguments)
                .await
                .map(|()| 0),
            Route::Watch => safeyolo_proxy::coord_operator::watch(&config, &formal_arguments[1..])
                .await
                .map(|()| 0),
            Route::Native => unreachable!("native command keeps its existing dispatch"),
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
        if code != 0 {
            std::process::exit(code);
        }
        return Ok(());
    }
    if arguments.first().is_some_and(|value| value == "policy") {
        arguments = safeyolo_proxy::operator_output::without_json(&arguments);
    }
    if arguments.first().is_some_and(|value| value == "codex") {
        return safeyolo_proxy::codex_package::run(&arguments[1..]).await;
    }
    if arguments.first().is_some_and(|value| value == "host") {
        return safeyolo_proxy::linux_host::run(&root, &arguments[1..]);
    }
    if arguments.first().is_some_and(|value| value == "tls") {
        return safeyolo_proxy::tls_commands::run(&config, &arguments[1..]).await;
    }
    if arguments.first().is_some_and(|value| value == "job") {
        let code = safeyolo_proxy::jobs::command(&config, &arguments[1..]).await?;
        if code != 0 {
            std::process::exit(code);
        }
        return Ok(());
    }
    if arguments.first().is_some_and(|value| value == "demo") {
        return safeyolo_proxy::demo::run(&config, &arguments[1..]).await;
    }
    if arguments.first().is_some_and(|value| value == "lab") {
        let code = safeyolo_proxy::lab::run(config, &arguments[1..]).await?;
        if code != 0 {
            std::process::exit(code);
        }
        return Ok(());
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "factory")
    {
        return safeyolo_proxy::factory::run(&config, &arguments[1..]).await;
    }
    if safeyolo_proxy::operator_commands::handles(&arguments) {
        return safeyolo_proxy::operator_commands::run(&config, &arguments).await;
    }
    if arguments
        .first()
        .is_some_and(|argument| argument == "dispatch")
    {
        return safeyolo_proxy::dispatch::run(&arguments[1..]);
    }
    if safeyolo_proxy::host_commands::handles(&arguments) {
        let code = safeyolo_proxy::host_commands::run(config, &arguments).await?;
        if code != 0 {
            std::process::exit(code);
        }
        return Ok(());
    }
    match arguments.as_slice() {
        [command, help] if command == "ssh-proxy" && help == "--help" => {
            println!("{}", safeyolo_proxy::ssh_proxy::HELP);
            Ok(())
        }
        [command, host, port] if command == "ssh-proxy" => {
            safeyolo_proxy::ssh_proxy::run(host, port.parse()?).await
        }
        [command] if command == "init" => {
            safeyolo_proxy::host_root::refuse_root("create an instance")?;
            initialize(&root, &config)
        }
        [version] if version == "--version" => {
            println!(
                "safeyolo {} commit={} profile={}",
                env!("CARGO_PKG_VERSION"),
                env!("SAFEYOLO_BUILD_REVISION"),
                env!("SAFEYOLO_BUILD_PROFILE"),
            );
            Ok(())
        }
        [policy, command] if policy == "policy" && command == "capabilities" => {
            safeyolo_proxy::policy::capabilities::print(
                safeyolo_proxy::operator_output::json_requested(),
            )
        }
        [policy, command, flag]
            if policy == "policy" && command == "capabilities" && flag == "--json" =>
        {
            safeyolo_proxy::policy::capabilities::print(true)
        }
        [signals, rest @ ..] if signals == "signals" => {
            let directory = if rest.first().is_some_and(|arg| arg == "--help") {
                config.parent().unwrap_or(Path::new(".")).to_owned()
            } else {
                policy_directory(&config)?
            };
            safeyolo_proxy::signals::command(&directory, rest).await
        }
        [policy, feeds, rest @ ..] if policy == "policy" && feeds == "feeds" => {
            let directory = if rest
                .first()
                .is_some_and(|argument| matches!(argument.as_str(), "--help" | "example"))
            {
                config.parent().unwrap_or(Path::new(".")).to_owned()
            } else {
                policy_directory(&config)?
            };
            safeyolo_proxy::policy_feeds::command(&directory, rest).await
        }
        [policy, command, path] if policy == "policy" && command == "check" => {
            check(Path::new(path), &policy_directory(&config)?)
        }
        [policy, command, snapshot, path, rest @ ..]
            if policy == "policy" && command == "assess" =>
        {
            if !rest.is_empty() && rest != ["--json"] {
                return Err(
                    "usage: safeyolo policy assess SNAPSHOT_REQUEST_ID FILE [--json]".into(),
                );
            }
            let source = zeroize::Zeroizing::new(std::fs::read_to_string(path)?);
            let definitions = safeyolo_proxy::policy::capabilities::discover();
            let result = admin(&config,"/admin/policy/assess",Method::POST,
                json!({"snapshot_request_id":snapshot,"source":source.as_str(),"definition_version":definitions["definition_version"]}),Duration::from_secs(60)).await?;
            if rest == ["--json"] || safeyolo_proxy::operator_output::json_requested() {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                safeyolo_proxy::operator_commands::show_policy_assessment(&result);
            }
            Ok(())
        }
        [policy, command, approval, flag, operation, rest @ ..]
            if policy == "policy" && command == "restore" && flag == "--operation-id" =>
        {
            if !rest.is_empty() && rest != ["--json"] {
                return Err(
                    "usage: safeyolo policy restore APPROVAL_ID --operation-id req-ID [--json]"
                        .into(),
                );
            }
            let result = admin(
                &config,
                "/admin/policy/restore",
                Method::POST,
                json!({"approval_id":approval,"operation_id":operation}),
                Duration::from_secs(60),
            )
            .await?;
            if rest == ["--json"] || safeyolo_proxy::operator_output::json_requested() {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                safeyolo_proxy::operator_commands::show_policy_assessment(&result["assessment"]);
                println!(
                    "Restore prepared: {}. Inspect and decide through safeyolo approvals.",
                    result["approval_id"]
                );
            }
            Ok(())
        }
        [policy, command, path, request] if policy == "policy" && command == "evaluate" => {
            let policy =
                Policy::from_native_candidate(Path::new(path), &policy_directory(&config)?)?;
            let candidate: safeyolo_proxy::policy::checks::Candidate =
                serde_json::from_slice(&std::fs::read(request)?)?;
            let result = policy.evaluate_candidate(&candidate.request()).await?;
            safeyolo_proxy::operator_output::policy(
                &json!({"policy_file":path,"request_file":request,"result":result}),
            )?;
            Ok(())
        }
        [config, command, path] if config == "config" && command == "check" => {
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
        [command, rest @ ..] if command == "credentials" => {
            credential_commands::credentials(&config, rest).await
        }
        [command, rest @ ..] if command == "services" => {
            credential_commands::services(&config, rest).await
        }
        [command, rest @ ..] if command == "test-context" => context_command(rest).await,
        [command, rest @ ..] if command == "coord" => {
            safeyolo_proxy::coord_rooms::run(&config, rest).await
        }
        [guest, stage, home, share, assets, context]
            if guest == "guest-command" && stage == "stage" =>
        {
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
        [policy, command] if policy == "policy" && command == "show" => {
            let result = admin(
                &config,
                "/admin/policy/baseline",
                Method::GET,
                Value::Null,
                Duration::from_secs(5),
            )
            .await
            .or_else(|error| {
                safeyolo_proxy::operator_output::saved_policy(&config, &error.to_string())
            })?;
            safeyolo_proxy::operator_output::policy(&result)?;
            Ok(())
        }
        [policy, command, path] if policy == "policy" && command == "apply" => {
            Policy::from_native_candidate(Path::new(path), &policy_directory(&config)?)?;
            let source = Policy::read_native_candidate(Path::new(path))?;
            match admin(&config, "/admin/policy/baseline", Method::PUT, json!({"source":source.as_str()}), Duration::from_secs(5)).await {
                Ok(result) if result["status"] == "active" => {
                    if safeyolo_proxy::operator_output::json_requested() { safeyolo_proxy::operator_output::json(&result)?; }
                    else { println!("{}", safeyolo_proxy::cli_spec::template("policy", "active", &[])); }
                    Ok(())
                }
                Ok(_) => Err("Admin API did not confirm activation; run policy show to inspect saved and active state".into()),
                Err(error) => {
                    eprintln!("Policy apply failed: {error}");
                    match admin(&config, "/admin/policy/baseline", Method::GET, Value::Null, Duration::from_secs(5)).await {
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
        _ => Err(safeyolo_proxy::cli_spec::UsageError(help::usage_error(&arguments)).into()),
    }
}

#[tokio::main]
async fn main() {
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
