//! Fill missing terminal inputs, then use the existing credential operations.

use super::*;
use safeyolo_host_lifecycle::subscription_login::{self, Client};
use safeyolo_proxy::{credential_source, native_config::CredentialSource, terminal_input};
use std::path::PathBuf;

pub(super) fn text(state: &str, fields: &[(&str, &str)]) -> String {
    cli_spec::template("credentials", state, fields)
}

pub(super) fn command(config: &Path) -> String {
    // Use the same selection logic as native host commands, including custom
    // executable/environment selections. This function performs no mutation.
    safeyolo_proxy::operator_output::instance_command(config).unwrap_or_else(|_| "safeyolo".into())
}

fn name(prompt: &str) -> Result<Option<String>, Error> {
    loop {
        let Some(value) = terminal_input::prompt(prompt)? else {
            return Ok(None);
        };
        if value.eq_ignore_ascii_case("q") {
            return Ok(None);
        }
        if !value.is_empty() {
            return Ok(Some(value));
        }
        eprintln!("{}", text("name_invalid", &[]));
    }
}

fn argument(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == flag)
        .map(|pair| pair[1].clone())
}

fn login_path(client: Client) -> PathBuf {
    let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
    match client {
        Client::Claude => home.join(".claude/.credentials.json"),
        Client::Codex => std::env::var_os("CODEX_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".codex"))
            .join("auth.json"),
    }
}

async fn import(args: &mut Vec<String>) -> Result<bool, Error> {
    let selected_client = argument(args, "--client");
    let selected_file = argument(args, "--auth-file");
    let mut files = [
        (Client::Claude, login_path(Client::Claude)),
        (Client::Codex, login_path(Client::Codex)),
    ];
    let client = if let Some(client) = selected_client {
        match client.as_str() {
            "claude" => Client::Claude,
            "codex" => Client::Codex,
            _ => return Err("--client must be codex or claude".into()),
        }
    } else {
        println!("{}", text("import_title", &[]));
        for (index, (client, path)) in files.iter().enumerate() {
            let observation = subscription_login::inspect(path, *client);
            let available = observation["state"] == "found";
            println!(
                "  {}  {} - {}",
                index + 1,
                if *client == Client::Claude {
                    "Claude"
                } else {
                    "Codex"
                },
                if available {
                    "supported host login found (account identity unavailable)"
                } else {
                    "no supported host login found"
                }
            );
        }
        println!("  q  Cancel");
        let Some(choice) = cli_spec::choose("credentials", "import_client", &[], None)? else {
            return Ok(false);
        };
        if choice == "1" {
            Client::Claude
        } else {
            Client::Codex
        }
    };
    let label = if client == Client::Claude {
        "claude"
    } else {
        "codex"
    };
    if argument(args, "--client").is_none() {
        args.extend(["--client".into(), label.into()]);
    }
    let path = if let Some(path) = selected_file {
        PathBuf::from(path)
    } else {
        let candidate = files
            .iter_mut()
            .find(|(kind, _)| *kind == client)
            .unwrap()
            .1
            .clone();
        if subscription_login::inspect(&candidate, client)["state"] == "found" {
            candidate
        } else {
            println!("{}", text("import_absent", &[]));
            let Some(choice) = cli_spec::choose("credentials", "host_absent", &[], None)? else {
                return Ok(false);
            };
            if choice == "b" {
                return Ok(false);
            }
            let mut first = true;
            loop {
                let Some(path) = name(&text(
                    if first {
                        "host_file"
                    } else {
                        "host_file_retry"
                    },
                    &[],
                ))?
                else {
                    return Ok(false);
                };
                let path = PathBuf::from(path);
                if subscription_login::inspect(&path, client)["state"] == "found" {
                    break path;
                }
                first = false;
                eprintln!(
                    "Unsupported {} login file. Nothing imported.",
                    if client == Client::Claude {
                        "Claude"
                    } else {
                        "Codex"
                    }
                );
            }
        }
    };
    if args.get(1).is_none_or(|value| value.starts_with('-')) {
        let default = format!("{label}-main");
        let Some(answer) =
            terminal_input::prompt(&text("import_name_prompt", &[("default", &default)]))?
        else {
            return Ok(false);
        };
        if answer.eq_ignore_ascii_case("q") {
            return Ok(false);
        }
        args.insert(1, if answer.is_empty() { default } else { answer });
    }
    // Validate the selected file with the real importer before asking consent.
    subscription_login::import_login(client, &args[1], login_input(&path)?)?;
    println!("{}", text("import_consent", &[]));
    if cli_spec::choose("credentials", "import", &[], None)?.as_deref() != Some("y") {
        return Ok(false);
    }
    if argument(args, "--auth-file").is_none() {
        args.extend(["--auth-file".into(), path.to_string_lossy().into_owned()]);
    }
    Ok(true)
}

/// Collect reference metadata in its displayed order. Selecting a local value
/// returns to the existing add guide without changing the saved preference.
async fn reference(
    config: &Path,
    args: &mut Vec<String>,
) -> Result<Option<CredentialSource>, Error> {
    let missing_name = args.get(1).is_none_or(|value| value.starts_with('-'));
    if argument(args, "--reference").is_some() && !missing_name {
        return Ok(Some(CredentialSource::Onepassword));
    }
    let observed = credential_source::provider_state(config).await;
    if missing_name && observed != "usable" && argument(args, "--provider").is_none() {
        println!(
            "{}",
            text(
                "reference_source",
                &[(
                    "provider_state",
                    credential_source::provider_label(observed)
                )]
            )
        );
        match cli_spec::choose("credentials", "reference_source", &[], None)?.as_deref() {
            Some("1") => {
                args[0] = "add".into();
                return Ok(Some(CredentialSource::Local));
            }
            Some("2") => {}
            _ => {
                println!("{}", text("reference_not_saved", &[]));
                return Ok(None);
            }
        }
    }
    if !credential_source::require_provider(config).await? {
        println!(
            "{}",
            text(
                if observed == "missing" {
                    "reference_source_cancelled"
                } else {
                    "reference_not_saved"
                },
                &[("command", &command(config))]
            )
        );
        return Ok(None);
    }
    if missing_name {
        let selected = name(&text("name_prompt", &[]))?.ok_or(terminal_input::Cancelled)?;
        args.insert(1, selected);
    }
    if argument(args, "--reference").is_none() {
        loop {
            let selected = terminal_input::prompt(&text("reference_prompt", &[]))?
                .ok_or(terminal_input::Cancelled)?;
            if selected.eq_ignore_ascii_case("q") {
                return Err(terminal_input::Cancelled.into());
            }
            if ExternalReference::Onepassword(selected.clone())
                .validate()
                .is_ok()
            {
                args.extend(["--reference".into(), selected]);
                break;
            }
            eprintln!("{}", text("reference_invalid", &[]));
        }
    }
    if argument(args, "--type").is_none() {
        println!("{}", text("reference_kind", &[]));
        let selected = cli_spec::choose("credentials", "reference_kind", &[], None)?
            .ok_or(terminal_input::Cancelled)?;
        args.extend([
            "--type".into(),
            if selected == "1" { "api_key" } else { "bearer" }.into(),
        ]);
    }
    if argument(args, "--provider").is_none() {
        args.extend(["--provider".into(), "onepassword".into()]);
    }
    Ok(Some(CredentialSource::Onepassword))
}

pub(super) async fn complete(
    config: &Path,
    arguments: &[String],
) -> Result<Option<Vec<String>>, Error> {
    let mut args = arguments.to_vec();
    let operation = args.first().map(String::as_str).unwrap_or("");
    let terminal =
        std::io::stdin().is_terminal() && !safeyolo_proxy::operator_output::json_requested();
    let named = matches!(operation, "add" | "reference" | "import-client");
    let missing_name = named && args.get(1).is_none_or(|value| value.starts_with('-'));
    if !terminal {
        if missing_name {
            return Err(cli_spec::UsageError(format!("Missing credential name.\nUsage: {} credentials {operation} NAME\nOptions: {} credentials {operation} --help", command(config), command(config))).into());
        }
        // Validate inputs before a hidden read or creation of a first store.
        if operation == "add" {
            let fields = options(args.get(2..).unwrap_or_default())?;
            if fields.get("--type") != Some(&"github_app")
                && !["--value-file", "--value-env", "--stdin"]
                    .iter()
                    .any(|key| fields.contains_key(key))
            {
                return Err(cli_spec::UsageError("Select --value-file FILE, --value-env NAME or --stdin for noninteractive input.".into()).into());
            }
        }
        return Ok(Some(args));
    }
    if operation == "import-client"
        && (missing_name
            || argument(&args, "--client").is_none()
            || argument(&args, "--auth-file").is_none())
    {
        if !import(&mut args).await? {
            println!("{}", text("import_cancelled", &[]));
            return Ok(None);
        }
        return Ok(Some(args));
    }
    if operation == "init" {
        println!(
            "1Password key/token source: {}.",
            credential_source::provider_label(credential_source::provider_state(config).await)
        );
    }
    if !matches!(operation, "add" | "reference") {
        return Ok(Some(args));
    }
    if argument(&args, "--type").as_deref() == Some("github_app") {
        if operation != "add" {
            return Err(cli_spec::UsageError(
                "GitHub App keys use credentials add with explicit App and installation bindings."
                    .into(),
            )
            .into());
        }
        if missing_name {
            let selected = name(&text("name_prompt", &[]))?.ok_or(terminal_input::Cancelled)?;
            args.insert(1, selected);
        }
        // App key/binding input is explicit. Keep the existing storage owner;
        // do not send a signing key through the generic bearer-source guide.
        return Ok(Some(args));
    }
    if let Some(kind) = argument(&args, "--type")
        && (!matches!(kind.as_str(), "api_key" | "bearer" | "oauth2")
            || operation == "reference" && kind == "oauth2")
    {
        return Err(cli_spec::UsageError("Select api_key or bearer; OAuth renewal uses credentials add with its required renewal inputs.".into()).into());
    }
    let local_reference = if operation == "reference" {
        match reference(config, &mut args).await? {
            Some(CredentialSource::Onepassword) => return Ok(Some(args)),
            Some(CredentialSource::Local) => true,
            None => return Ok(None),
        }
    } else {
        false
    };
    if missing_name {
        let name = name(&text("name_prompt", &[]))?.ok_or(terminal_input::Cancelled)?;
        args.insert(1, name);
    }
    let explicit_source = ["--value-file", "--value-env", "--stdin", "--reference"]
        .iter()
        .any(|flag| args.iter().any(|arg| arg == flag));
    if explicit_source {
        return Ok(Some(args));
    }
    let mut source = if local_reference {
        Some(CredentialSource::Local)
    } else {
        credential_source::select(config, false).await?
    };
    if source.is_none() {
        return Ok(None);
    }
    let mut source_is_preference = !local_reference;
    let kind = if let Some(kind) = argument(&args, "--type") {
        kind
    } else {
        loop {
            println!(
                "{}",
                text(
                    if source_is_preference {
                        "source_saved"
                    } else {
                        "source_selected"
                    },
                    &[(
                        "source",
                        if source == Some(CredentialSource::Onepassword) {
                            "1Password"
                        } else {
                            "SafeYOLO local vault"
                        }
                    )]
                )
            );
            println!("{}", text("kind", &[]));
            let Some(choice) = cli_spec::choose("credentials", "kind", &[], None)? else {
                return Err(terminal_input::Cancelled.into());
            };
            match choice.as_str() {
                "1" => break "api_key".into(),
                "2" => break "bearer".into(),
                "3" => {
                    let mut imported = vec!["import-client".into(), args[1].clone()];
                    return Ok(if import(&mut imported).await? {
                        Some(imported)
                    } else {
                        None
                    });
                }
                "s" => {
                    if let Some(selected) = credential_source::select(config, true).await? {
                        source = Some(selected);
                        source_is_preference = true;
                    }
                }
                _ => unreachable!(),
            }
        }
    };
    if argument(&args, "--type").is_none() {
        args.extend(["--type".into(), kind.clone()]);
    }
    if source == Some(CredentialSource::Onepassword) {
        if !credential_source::require_provider(config).await? {
            return Ok(None);
        }
        loop {
            let Some(reference) = terminal_input::prompt(&text("reference_prompt", &[]))? else {
                return Ok(None);
            };
            if reference.eq_ignore_ascii_case("q") {
                return Ok(None);
            }
            if ExternalReference::Onepassword(reference.clone())
                .validate()
                .is_ok()
            {
                args[0] = "reference".into();
                args.extend([
                    "--provider".into(),
                    "onepassword".into(),
                    "--reference".into(),
                    reference,
                ]);
                break;
            }
            eprintln!("{}", text("reference_invalid", &[]));
        }
    } else {
        println!(
            "{}",
            text(
                if kind == "api_key" {
                    "api_key_help"
                } else {
                    "bearer_help"
                },
                &[]
            )
        );
    }
    Ok(Some(args))
}
