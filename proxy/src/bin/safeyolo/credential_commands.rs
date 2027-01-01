//! Native host credential setup and the existing operator service operations.

use std::{
    collections::BTreeMap,
    io::{IsTerminal, Read, Write},
    path::Path,
    time::Duration,
};

use hyper::Method;
use safeyolo_proxy::{
    Error, cli_spec,
    credentials::{self, Credential, ExternalReference, Secret},
    native_config,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

pub const CREDENTIAL_HELP: &str = safeyolo_proxy::cli_spec::usage::CREDENTIALS;

pub const SERVICE_HELP: &str = safeyolo_proxy::cli_spec::usage::SERVICES;

fn options(arguments: &[String]) -> Result<BTreeMap<&str, &str>, Error> {
    let mut fields = BTreeMap::new();
    let mut arguments = arguments.iter();
    while let Some(key) = arguments.next() {
        if !key.starts_with("--") {
            return Err("expected a named option".into());
        }
        let value = if matches!(key.as_str(), "--stdin" | "--allow-agent-egress" | "--add") {
            "true"
        } else {
            arguments
                .next()
                .ok_or_else(|| format!("{key} requires a value"))?
        };
        if fields.insert(key.as_str(), value).is_some() {
            return Err("duplicate option".into());
        }
    }
    Ok(fields)
}

fn validate_options(fields: &BTreeMap<&str, &str>, allowed: &[&str]) -> Result<(), Error> {
    if fields.keys().any(|key| !allowed.contains(key)) {
        return Err("unknown option; see --help".into());
    }
    Ok(())
}

fn file_secret(path: &str) -> Result<Secret, Error> {
    let value = Zeroizing::new(
        std::fs::read_to_string(path).map_err(|_| "cannot read credential input file")?,
    );
    Ok(Secret::new(value.trim_end_matches(['\r', '\n'])))
}

fn login_input(path: &Path) -> Result<std::fs::File, Error> {
    use std::os::unix::fs::OpenOptionsExt;
    let path = path
        .canonicalize()
        .map_err(|_| "cannot resolve selected login input")?;
    let input = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "cannot open selected login input")?;
    if !input.metadata()?.is_file() {
        return Err("login input must be a regular file".into());
    }
    Ok(input)
}

fn read_value(fields: &BTreeMap<&str, &str>) -> Result<Secret, Error> {
    let kind = if fields.get("--type") == Some(&"api_key") {
        "api_key_prompt"
    } else {
        "bearer_prompt"
    };
    loop {
        let value = read_secret(fields, &cli_spec::template("credentials", kind, &[]))?;
        if !value.expose_secret().is_empty() {
            return Ok(value);
        }
        if !std::io::stdin().is_terminal() {
            return Err("credential value is empty".into());
        }
        eprintln!(
            "{} is empty. Enter a value, or press Ctrl-C to cancel.",
            if kind == "api_key_prompt" {
                "API key"
            } else {
                "Bearer token"
            }
        );
    }
}

fn read_secret(fields: &BTreeMap<&str, &str>, prompt: &str) -> Result<Secret, Error> {
    if ["--value-file", "--value-env", "--stdin"]
        .iter()
        .filter(|key| fields.contains_key(**key))
        .count()
        > 1
    {
        return Err("select one value source".into());
    }
    if let Some(path) = fields.get("--value-file") {
        return file_secret(path);
    }
    if let Some(name) = fields.get("--value-env") {
        return Ok(Secret::new(
            std::env::var(name).map_err(|_| "credential environment variable is unavailable")?,
        ));
    }
    let mut value = Zeroizing::new(String::new());
    let terminal = std::io::stdin().is_terminal();
    let mut echo = None;
    if terminal {
        let mut mode = std::mem::MaybeUninit::<libc::termios>::uninit();
        if unsafe { libc::tcgetattr(libc::STDIN_FILENO, mode.as_mut_ptr()) } != 0 {
            return Err("cannot disable terminal echo; use --value-file".into());
        }
        let original = unsafe { mode.assume_init() };
        let mut hidden = original;
        hidden.c_lflag &= !libc::ECHO;
        if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &hidden) } != 0 {
            return Err("cannot disable terminal echo; use --value-file".into());
        }
        echo = Some(TerminalEcho(original));
        if safeyolo_proxy::terminal_input::read_line(&mut value, || {
            eprint!("{prompt}");
            std::io::stderr().flush()
        })? == 0
        {
            return Err(safeyolo_proxy::terminal_input::Cancelled.into());
        }
    } else {
        std::io::stdin().read_to_string(&mut value)?;
    }
    drop(echo);
    Ok(Secret::new(value.trim_end_matches(['\r', '\n'])))
}

fn passphrase(fields: &BTreeMap<&str, &str>, creating: bool) -> Result<Secret, Error> {
    let value = if let Some(path) = fields.get("--passphrase-file") {
        file_secret(path)?
    } else if std::io::stdin().is_terminal() {
        loop {
            let value = read_secret(
                &BTreeMap::new(),
                &cli_spec::template(
                    "credentials",
                    if creating {
                        "new_passphrase"
                    } else {
                        "passphrase"
                    },
                    &[],
                ),
            )?;
            if !creating {
                break value;
            }
            let confirmation = read_secret(
                &BTreeMap::new(),
                &cli_spec::template("credentials", "repeat_passphrase", &[]),
            )?;
            if value.expose_secret() == confirmation.expose_secret() {
                break value;
            }
            eprintln!("{}", cli_spec::template("credentials", "mismatch", &[]));
        }
    } else {
        return Err("passphrase storage is locked; use --passphrase-file FILE or run this command in a terminal".into());
    };
    Ok(value)
}

fn open_storage(
    data_dir: &Path,
    fields: &BTreeMap<&str, &str>,
    writing: bool,
) -> Result<Option<(credentials::Vault, Option<Secret>)>, Error> {
    use credentials::Storage;
    let requested = fields
        .get("--storage")
        .map(|value| match *value {
            "local" => Ok(Storage::Local),
            "passphrase" => Ok(Storage::Passphrase),
            _ => Err("--storage must be local or passphrase"),
        })
        .transpose()?;
    let existing = credentials::storage(data_dir)?;
    if existing.is_some() && !data_dir.join("credentials.enc").try_exists()? {
        return Err("selected credential storage is unavailable; restore its encrypted file before retrying".into());
    }
    if existing.is_some() && requested.is_some() && existing != requested {
        return Err(
            "credential storage is already selected; this command cannot change its type".into(),
        );
    }
    let selected = match existing.or(requested) {
        Some(storage) => storage,
        None if !writing => return Ok(None),
        None if std::io::stdin().is_terminal()
            && !safeyolo_proxy::operator_output::json_requested() =>
        {
            eprintln!("{}", cli_spec::template("credentials", "storage", &[]));
            loop {
                let answer = cli_spec::choose("credentials", "storage", &[], None)?;
                match answer.as_deref() {
                    Some("1") => break Storage::Local,
                    Some("2") => break Storage::Passphrase,
                    Some("d") => eprintln!(
                        "{}",
                        cli_spec::template(
                            "credentials",
                            "storage_details",
                            &[(
                                "key_path",
                                &safeyolo_proxy::operator_output::path(
                                    &data_dir.join("credentials.key")
                                )
                            )]
                        )
                    ),
                    _ => return Err(safeyolo_proxy::terminal_input::Cancelled.into()),
                }
            }
        }
        None => {
            return Err(cli_spec::UsageError(cli_spec::template(
                "credentials",
                "storage_required",
                &[],
            ))
            .into());
        }
    };
    match selected {
        Storage::Local => {
            if fields.contains_key("--passphrase-file") {
                return Err("--passphrase-file requires passphrase storage".into());
            }
            let vault = if writing {
                Some(credentials::open(data_dir)?)
            } else {
                credentials::open_existing(data_dir)?
            };
            Ok(vault.map(|vault| (vault, None)))
        }
        Storage::Passphrase => {
            if existing.is_some()
                && std::io::stdin().is_terminal()
                && !fields.contains_key("--passphrase-file")
            {
                eprintln!("{}", cli_spec::template("credentials", "locked", &[]));
            }
            loop {
                let passphrase = passphrase(fields, existing.is_none())?;
                let vault = if existing.is_none() {
                    credentials::create_passphrase(data_dir, &passphrase)
                } else {
                    credentials::Vault::unlock_existing(
                        data_dir.join("credentials.enc"),
                        &passphrase,
                    )
                };
                match vault {
                    Ok(vault) => return Ok(Some((vault, Some(passphrase)))),
                    Err(error)
                        if error.kind == credentials::ErrorKind::Authentication
                            && std::io::stdin().is_terminal()
                            && !fields.contains_key("--passphrase-file") =>
                    {
                        eprintln!(
                            "{}",
                            cli_spec::template("credentials", "incorrect_passphrase", &[])
                        );
                        if safeyolo_proxy::terminal_input::prompt(&cli_spec::template(
                            "credentials",
                            "retry_passphrase",
                            &[],
                        ))?
                        .is_none_or(|answer| answer.eq_ignore_ascii_case("q"))
                        {
                            eprintln!(
                                "{}",
                                cli_spec::template("credentials", "remains_locked", &[])
                            );
                            return Err(safeyolo_proxy::terminal_input::Cancelled.into());
                        }
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }
    }
}

async fn store_credential(
    config_path: &Path,
    config: &safeyolo_proxy::Config,
    data_dir: &Path,
    fields: &BTreeMap<&str, &str>,
    record: Credential,
) -> Result<(), Error> {
    let (vault, passphrase) =
        open_storage(data_dir, fields, true)?.ok_or("credential storage unavailable")?;
    vault.store(record)?;
    unlock_proxy_after_storage_write(config_path, config, passphrase.as_ref()).await
}

async fn unlock_proxy_after_storage_write(
    config_path: &Path,
    config: &safeyolo_proxy::Config,
    passphrase: Option<&Secret>,
) -> Result<(), Error> {
    if let Some(passphrase) = passphrase {
        if config.readiness_file.is_file() {
            unlock_proxy(config_path, passphrase).await.map_err(|_| "credential storage written, but the running proxy is still locked; run credentials unlock before credential use")?;
        } else {
            eprintln!(
                "Credential storage written. After starting the proxy, run credentials unlock before credential use."
            );
        }
    }
    Ok(())
}

async fn unlock_proxy(config_path: &Path, passphrase: &Secret) -> Result<(), Error> {
    super::admin(
        config_path,
        "/admin/credentials/unlock",
        Method::POST,
        json!({"passphrase":passphrase.expose_secret()}),
        Duration::from_secs(5),
    )
    .await?;
    Ok(())
}

struct TerminalEcho(libc::termios);
impl Drop for TerminalEcho {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.0);
        }
        eprintln!();
    }
}

pub async fn credentials(config_path: &Path, arguments: &[String]) -> Result<(), Error> {
    let result = async {
        let Some(arguments) = guidance::complete(config_path, arguments).await? else {
            return Ok(());
        };
        credentials_inner(config_path, &arguments).await
    }
    .await;
    match result {
        Err(error)
            if error
                .downcast_ref::<safeyolo_proxy::terminal_input::Cancelled>()
                .is_some() =>
        {
            eprintln!("{}", guidance::text("cancelled", &[]));
            Ok(())
        }
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::Interrupted) =>
        {
            eprintln!("{}", guidance::text("cancelled", &[]));
            Err(error)
        }
        result => result,
    }
}

#[path = "credential_guidance.rs"]
mod guidance;

async fn credentials_inner(config_path: &Path, arguments: &[String]) -> Result<(), Error> {
    let selected_arguments = safeyolo_proxy::operator_output::without_json(arguments);
    let arguments = selected_arguments.as_slice();
    if arguments.is_empty() || arguments == ["--help"] {
        println!("{CREDENTIAL_HELP}");
        return Ok(());
    }
    if let [command, rest @ ..] = arguments
        && command == "provider"
    {
        let fields = options(rest)?;
        validate_options(&fields, &["--executable"])?;
        let executable = fields
            .get("--executable")
            .ok_or("--executable is required")?;
        if !Path::new(executable).is_absolute() {
            return Err("--executable must be an absolute host path".into());
        }
        let mut document: toml_edit::DocumentMut = std::fs::read_to_string(config_path)?.parse()?;
        document["onepassword_executable"] = toml_edit::value(*executable);
        let source = document.to_string();
        // Use the strict loader and same-directory paths before publication.
        let temporary =
            config_path.with_file_name(format!(".provider-{}.toml", uuid::Uuid::new_v4().simple()));
        use std::os::unix::fs::OpenOptionsExt;
        let result = (|| -> Result<(), Error> {
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&temporary)?;
            file.write_all(source.as_bytes())?;
            file.sync_all()?;
            native_config::read(&temporary)?;
            std::fs::rename(&temporary, config_path)?;
            Ok(())
        })();
        let _ = std::fs::remove_file(&temporary);
        result?;
        message(cli_spec::template(
            "credentials",
            "provider_saved",
            &[("path", executable)],
        ));
        return Ok(());
    }
    if let [command, fingerprint, rest @ ..] = arguments
        && command == "approve"
    {
        let fields = options(rest)?;
        validate_options(&fields, &["--destination"])?;
        let destination = fields
            .get("--destination")
            .ok_or("--destination is required")?;
        let response = super::admin(
            config_path,
            "/admin/policy/baseline/approve",
            Method::POST,
            json!({"destination":destination,"cred_id":fingerprint}),
            Duration::from_secs(5),
        )
        .await?;
        show_services(&response, &[])?;
        return Ok(());
    }
    if let [command, binding] = arguments
        && command == "refresh-host-task"
    {
        let value = super::admin(
            config_path,
            "/admin/credentials/refresh-host-task",
            Method::POST,
            json!({"binding":binding}),
            Duration::from_secs(10),
        )
        .await?;
        if safeyolo_proxy::operator_output::json_requested() {
            safeyolo_proxy::operator_output::json(&value)?;
        } else {
            println!(
                "Host task credential ready for {} until {}. Original enrolment and target are preserved; resume this binding.",
                value["binding"].as_str().unwrap_or(binding),
                value["expires_at"].as_str().unwrap_or("unknown")
            );
        }
        return Ok(());
    }
    let selected_config = format!("'{}'", config_path.to_string_lossy().replace('\'', "'\\''"));
    let config = native_config::read(config_path).map_err(|error| format!("Cannot read instance configuration {}: {error}. Inspect this instance with safeyolo --config {selected_config} doctor. To select another instance, use --instance-dir PATH", config_path.display()))?;
    let data_dir = config
        .data_dir
        .as_deref()
        .ok_or("credential data directory is unavailable")?;
    if let [command, rest @ ..] = arguments
        && command == "init"
    {
        let fields = options(rest)?;
        validate_options(&fields, &["--storage", "--passphrase-file"])?;
        let (vault, passphrase) =
            open_storage(data_dir, &fields, true)?.ok_or("credential storage unavailable")?;
        unlock_proxy_after_storage_write(config_path, &config, passphrase.as_ref()).await?;
        message(cli_spec::template(
            "credentials",
            if vault.metadata()?.is_empty() {
                "ready_empty"
            } else {
                "ready"
            },
            &[],
        ));
        return Ok(());
    }
    if let [command, name, rest @ ..] = arguments
        && command == "import-client"
    {
        if name.is_empty() {
            return Err("credential name is required".into());
        }
        let fields = options(rest)?;
        validate_options(
            &fields,
            &[
                "--client",
                "--auth-file",
                "--expires-at",
                "--storage",
                "--passphrase-file",
            ],
        )?;
        use safeyolo_host_lifecycle::subscription_login::{self, Client};
        let client = match fields.get("--client").copied() {
            Some("codex") => Client::Codex,
            Some("claude") => Client::Claude,
            _ => return Err("--client must be codex or claude".into()),
        };
        let path = fields.get("--auth-file").ok_or("--auth-file is required")?;
        let mut record =
            subscription_login::import_login(client, name, login_input(Path::new(path))?)?;
        if let Some(expiry) = fields.get("--expires-at") {
            record.expires_at = Some((*expiry).into());
            record.is_expired(time::OffsetDateTime::now_utc())?;
        }
        store_credential(config_path, &config, data_dir, &fields, record).await?;
        message(cli_spec::template(
            "credentials",
            "stored",
            &[
                ("name", name),
                (
                    "kind",
                    if client == Client::Claude {
                        "Claude subscription"
                    } else {
                        "Codex subscription"
                    },
                ),
            ],
        ));
        return Ok(());
    }
    if let [command, rest @ ..] = arguments
        && matches!(command.as_str(), "unlock" | "lock")
    {
        let fields = options(rest)?;
        validate_options(
            &fields,
            if command == "unlock" {
                &["--passphrase-file"]
            } else {
                &[]
            },
        )?;
        if credentials::storage(data_dir)? != Some(credentials::Storage::Passphrase) {
            return Err("passphrase storage is not selected".into());
        }
        if command == "unlock" {
            unlock_proxy(config_path, &passphrase(&fields, false)?).await?;
            message(cli_spec::template("credentials", "unlocked", &[]));
        } else {
            super::admin(
                config_path,
                "/admin/credentials/unlock",
                Method::DELETE,
                Value::Null,
                Duration::from_secs(5),
            )
            .await?;
            message(cli_spec::template("credentials", "proxy_locked", &[]));
        }
        return Ok(());
    }
    if let [command, name, rest @ ..] = arguments
        && command == "import-codex"
    {
        if name.is_empty() {
            return Err("credential name is required".into());
        }
        let fields = options(rest)?;
        validate_options(
            &fields,
            &[
                "--agent",
                "--auth-file",
                "--scope",
                "--expires-at",
                "--storage",
                "--passphrase-file",
            ],
        )?;
        let agent = fields.get("--agent").ok_or("--agent is required")?;
        let path = fields.get("--auth-file").ok_or("--auth-file is required")?;
        let policy = safeyolo_proxy::policy::Policy::from_native_path(
            config
                .policy_file
                .as_deref()
                .ok_or("policy file is unavailable")?,
        )?;
        let agent_id = policy
            .evidence_agent_id(agent)
            .ok_or("agent requires a unique configured identity")?
            .to_owned();
        let run_id = match fields.get("--scope").copied().unwrap_or("persistent") {
            "persistent" => None,
            "run" => Some(
                policy
                    .agent_run(agent)
                    .ok_or("agent has no current verified run")?
                    .run_id,
            ),
            _ => return Err("scope must be persistent or run".into()),
        };
        let run_scoped = run_id.is_some();
        use std::os::unix::fs::OpenOptionsExt;
        let path = Path::new(path)
            .canonicalize()
            .map_err(|_| "cannot resolve Codex login input")?;
        let input = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| "cannot open Codex login input")?;
        if !input.metadata()?.is_file() {
            return Err("Codex login input must be a regular file".into());
        }
        let mut record = safeyolo_proxy::credential_guard::codex::import_login(
            input,
            name,
            credentials::CodexAuthorization {
                import_id: uuid::Uuid::new_v4().to_string(),
                agent: (*agent).into(),
                agent_id,
                run_id,
            },
        )?;
        record.expires_at = fields.get("--expires-at").map(|value| value.to_string());
        if record.is_expired(time::OffsetDateTime::now_utc())? {
            return Err("Codex authorization expiry is invalid or already expired".into());
        }
        store_credential(config_path, &config, data_dir, &fields, record).await?;
        message(guidance::text(
            if run_scoped {
                "adopt_run"
            } else {
                "adopt_persistent"
            },
            &[
                ("name", agent),
                (
                    "expiry",
                    fields.get("--expires-at").copied().unwrap_or("none"),
                ),
            ],
        ));
        return Ok(());
    }
    match arguments {
        [command, rest @ ..] if command == "list" => {
            let fields = options(rest)?;
            validate_options(&fields, &["--passphrase-file"])?;
            let opened = open_storage(data_dir, &fields, false)?;
            let absent = opened.is_none();
            let metadata = opened
                .map(|(vault, _)| vault.metadata())
                .transpose()?
                .unwrap_or_default();
            let metadata = serde_json::to_value(metadata)?;
            if safeyolo_proxy::operator_output::json_requested() {
                safeyolo_proxy::operator_output::json(&metadata)?;
            } else if absent {
                println!(
                    "{}",
                    guidance::text("absent", &[("command", &guidance::command(config_path))])
                );
            } else if let Some(rows) = metadata.as_array() {
                if rows.is_empty() {
                    println!(
                        "{}",
                        guidance::text("empty", &[("command", &guidance::command(config_path))])
                    );
                } else {
                    let mut rows = rows.clone();
                    rows.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
                    for row in &mut rows {
                        row["kind"] = match row["subscription_client"].as_str() {
                            Some("claude") => "Claude subscription",
                            Some("codex") => "Codex subscription",
                            _ => match row["type"].as_str() {
                                Some("api_key") => "API key",
                                Some("oauth2") => "OAuth 2.0",
                                _ => "Bearer token",
                            },
                        }
                        .into();
                        row["source"] =
                            if let Some(reference) = row["reference"]["reference"].as_str() {
                                format!(
                                    "1Password: {}",
                                    reference.trim_start_matches("op://").replace('/', " / ")
                                )
                            } else {
                                "Local vault".into()
                            }
                            .into();
                    }
                    safeyolo_proxy::operator_output::rows(
                        &rows,
                        &[("NAME", "name"), ("KIND", "kind"), ("SOURCE", "source")],
                    );
                }
            }
        }
        [command, name, rest @ ..] if command == "remove" => {
            let fields = options(rest)?;
            validate_options(&fields, &["--passphrase-file"])?;
            let Some((vault, _)) = open_storage(data_dir, &fields, false)? else {
                message(guidance::text("not_found", &[("name", name)]));
                return Ok(());
            };
            if !vault.remove(name)? {
                message(guidance::text("not_found", &[("name", name)]));
                return Ok(());
            }
            message(guidance::text("removed", &[("name", name)]));
        }
        [command, name, rest @ ..] if matches!(command.as_str(), "add" | "reference") => {
            let fields = options(rest)?;
            let allowed: &[&str] = if command == "reference" {
                &[
                    "--type",
                    "--provider",
                    "--reference",
                    "--storage",
                    "--passphrase-file",
                ]
            } else {
                &[
                    "--type",
                    "--value-file",
                    "--value-env",
                    "--stdin",
                    "--refresh-token-file",
                    "--token-url",
                    "--client-id",
                    "--client-secret-file",
                    "--expires-at",
                    "--app-id",
                    "--installation-id",
                    "--repository",
                    "--permissions-file",
                    "--storage",
                    "--passphrase-file",
                ]
            };
            validate_options(&fields, allowed)?;
            let kind = *fields.get("--type").unwrap_or(&"bearer");
            if !matches!(kind, "bearer" | "api_key" | "oauth2" | "github_app") {
                return Err("type must be bearer, api_key, oauth2, or github_app".into());
            }
            if kind == "oauth2"
                && (!fields.contains_key("--refresh-token-file")
                    || !fields.contains_key("--token-url"))
            {
                return Err(cli_spec::UsageError(guidance::text("oauth_required", &[])).into());
            }
            if name.is_empty() {
                return Err("credential name is required".into());
            }
            let mut record = if kind == "github_app" {
                if command != "add"
                    || [
                        "--value-file",
                        "--value-env",
                        "--stdin",
                        "--refresh-token-file",
                        "--token-url",
                        "--expires-at",
                    ]
                    .iter()
                    .any(|k| fields.contains_key(k))
                {
                    return Err("GitHub App setup requires host key and binding options; token values and external references are not accepted".into());
                }
                let app = safeyolo_github_checks::App {
                    app_id: fields
                        .get("--app-id")
                        .ok_or("--app-id is required")?
                        .parse()?,
                    installation_id: fields
                        .get("--installation-id")
                        .ok_or("--installation-id is required")?
                        .parse()?,
                    repository: fields
                        .get("--repository")
                        .ok_or("--repository is required")?
                        .to_string(),
                    permissions: serde_json::from_slice(&std::fs::read(
                        fields
                            .get("--permissions-file")
                            .ok_or("--permissions-file is required")?,
                    )?)?,
                };
                app.validate()?;
                let key = file_secret(
                    fields
                        .get("--client-secret-file")
                        .ok_or("--client-secret-file is required")?,
                )?;
                app.token_request(
                    key.expose_secret(),
                    time::OffsetDateTime::now_utc().unix_timestamp(),
                )?;
                let mut record = Credential::new(name, kind, Secret::new(""));
                record.github_app = Some(app);
                record.client_secret = Some(key);
                record
            } else if command == "reference" {
                if fields.get("--provider") != Some(&"onepassword") {
                    return Err("provider must be onepassword".into());
                }
                let reference = ExternalReference::Onepassword(
                    fields
                        .get("--reference")
                        .ok_or("--reference is required")?
                        .to_string(),
                );
                reference.validate()?;
                let mut record = Credential::new(name, kind, Secret::new(""));
                record.reference = Some(reference);
                record
            } else {
                let value = read_value(&fields)?;
                if value.expose_secret().is_empty() {
                    return Err("credential value is empty".into());
                }
                Credential::new(name, kind, value)
            };
            record.refresh_token = fields
                .get("--refresh-token-file")
                .map(|path| file_secret(path))
                .transpose()?;
            if record.client_secret.is_none() {
                record.client_secret = fields
                    .get("--client-secret-file")
                    .map(|path| file_secret(path))
                    .transpose()?;
            }
            record.token_url = fields.get("--token-url").map(|value| value.to_string());
            record.client_id = fields.get("--client-id").map(|value| value.to_string());
            record.expires_at = fields.get("--expires-at").map(|value| value.to_string());
            record.is_expired(time::OffsetDateTime::now_utc())?;
            store_credential(config_path, &config, data_dir, &fields, record).await?;
            message(guidance::text(
                "stored",
                &[
                    ("name", name),
                    (
                        "kind",
                        if command == "reference" {
                            "1Password reference"
                        } else if kind == "api_key" {
                            "API key"
                        } else if kind == "oauth2" {
                            "OAuth 2.0"
                        } else {
                            "Bearer token"
                        },
                    ),
                ],
            ));
        }
        _ => return Err("invalid credentials command; see credentials --help".into()),
    }
    Ok(())
}

pub async fn services(config: &Path, arguments: &[String]) -> Result<(), Error> {
    let selected_arguments = safeyolo_proxy::operator_output::without_json(arguments);
    let arguments = selected_arguments.as_slice();
    match arguments {
        [command, target, issuer, grant, rest @ ..] if command == "assess-host" => {
            let fields = options(rest)?;
            validate_options(&fields, &["--proposed-grant", "--known-effects"])?;
            let proposed = fields
                .get("--proposed-grant")
                .map(std::fs::read_to_string)
                .transpose()?;
            let history = fields
                .get("--known-effects")
                .map(std::fs::read_to_string)
                .transpose()?;
            let result = safeyolo_proxy::services::authoring::assess_host(
                &std::fs::read_to_string(target)?,
                issuer,
                grant,
                proposed.as_deref(),
                history.as_deref(),
                safeyolo_proxy::host_execution::now(),
            )
            .map_err(|error| -> Error {
                if error.to_string() == "selected issuer grant is unavailable" {
                    cli_spec::template("host", "missing", &[("grant", grant), ("source", target)])
                        .into()
                } else {
                    error
                }
            })?;
            if safeyolo_proxy::operator_output::json_requested() {
                safeyolo_proxy::operator_output::json(&result)?;
            } else {
                show_host_assessment(&result, target, grant)?;
            }
            return Ok(());
        }
        [command, path] if command == "generate" => {
            let generated =
                safeyolo_proxy::services::authoring::generate(&std::fs::read_to_string(path)?)?;
            println!("{}", serde_json::to_string_pretty(&generated)?);
            return Ok(());
        }
        [command, path] if command == "check" => {
            println!(
                "{}",
                safeyolo_proxy::services::authoring::check(&std::fs::read_to_string(path)?, None)?
            );
            return Ok(());
        }
        [command, package, generated] if command == "check" => {
            println!(
                "{}",
                safeyolo_proxy::services::authoring::check(
                    &std::fs::read_to_string(package)?,
                    Some(&std::fs::read_to_string(generated)?)
                )?
            );
            return Ok(());
        }
        _ => (),
    }
    if arguments.is_empty() || arguments == ["--help"] {
        println!("{SERVICE_HELP}");
        return Ok(());
    }
    let (path, method, body) = match arguments {
        [command] if command == "list" => ("/admin/services".to_owned(), Method::GET, Value::Null),
        [command, name] if command == "show" => {
            let catalogue = super::admin(
                config,
                "/admin/services",
                Method::GET,
                Value::Null,
                Duration::from_secs(5),
            )
            .await?;
            let mut service = catalogue["services"]
                .as_array()
                .and_then(|services| {
                    services
                        .iter()
                        .find(|service| service["definition"]["name"] == *name)
                })
                .cloned()
                .ok_or("service is not loaded in the running catalogue; use services list to inspect the latest catalogue reload")?;
            service["catalogue_reload"] = catalogue["catalogue_reload"].clone();
            show_services(&service, arguments)?;
            return Ok(());
        }
        [command, agent] if command == "authorized" => (
            format!("/admin/agents/{}/services", segment(agent)),
            Method::GET,
            Value::Null,
        ),
        [command, agent, service] if command == "revoke" => (
            format!(
                "/admin/agents/{}/services/{}",
                segment(agent),
                segment(service)
            ),
            Method::DELETE,
            Value::Null,
        ),
        [command, agent, service, rest @ ..] if command == "authorize" => {
            let fields = options(rest)?;
            validate_options(
                &fields,
                &[
                    "--capability",
                    "--credential",
                    "--account",
                    "--host",
                    "--allow-agent-egress",
                    "--add",
                ],
            )?;
            let mut body = json!({"service": service, "capability":fields.get("--capability").ok_or("--capability is required")?});
            for (option, field) in [
                ("--credential", "credential"),
                ("--account", "account"),
                ("--host", "host"),
            ] {
                if let Some(value) = fields.get(option) {
                    body[field] = json!(value);
                }
            }
            body["allow_agent_egress"] = json!(fields.contains_key("--allow-agent-egress"));
            if fields.contains_key("--add") {
                body["add_capability"] = json!(true);
            }
            (
                format!("/admin/agents/{}/services", segment(agent)),
                Method::POST,
                body,
            )
        }
        [command, agent, service, capability, rest @ ..] if command == "bind" => {
            let fields = options(rest)?;
            validate_options(&fields, &["--bindings"])?;
            let bindings: Value = serde_json::from_slice(&std::fs::read(
                fields.get("--bindings").ok_or("--bindings is required")?,
            )?)?;
            let catalogue = super::admin(
                config,
                "/admin/services",
                Method::GET,
                Value::Null,
                Duration::from_secs(5),
            )
            .await?;
            let definition = catalogue["services"]
                .as_array()
                .and_then(|services| {
                    services
                        .iter()
                        .find(|row| row["definition"]["name"] == *service)
                })
                .ok_or("service is not loaded in the running catalogue")?;
            let contract = definition["definition"]["capabilities"][capability]["contract"].clone();
            if contract.is_null() {
                return Err("capability has no contract to bind".into());
            }
            let contract: safeyolo_proxy::contracts::ContractTemplate =
                serde_json::from_value(contract)?;
            let operations = contract
                .grantable_operations()
                .map(|operation| &operation.name)
                .collect::<Vec<_>>();
            (
                "/admin/gateway/contract-binding".into(),
                Method::POST,
                json!({"agent":agent,"service":service,"capability":capability,"bindings":bindings,"template":contract.template,"grantable_operations":operations}),
            )
        }
        [command] if command == "approvals" => {
            ("/admin/approvals".into(), Method::GET, Value::Null)
        }
        [command, agent, service, method, path, rest @ ..] if command == "approve" => {
            let fields = options(rest)?;
            validate_options(&fields, &["--lifetime"])?;
            (
                "/admin/gateway/grant".into(),
                Method::POST,
                json!({"agent":agent,"service":service,"method":method,"path":path,"lifetime":fields.get("--lifetime").unwrap_or(&"once")}),
            )
        }
        [command] if command == "grants" => {
            ("/admin/gateway/grants".into(), Method::GET, Value::Null)
        }
        [command, id] if command == "revoke-grant" => (
            format!("/admin/gateway/grants/{}", segment(id)),
            Method::DELETE,
            Value::Null,
        ),
        _ => return Err("invalid services command; see services --help".into()),
    };
    let response = super::admin(config, &path, method, body, Duration::from_secs(5)).await?;
    show_services(&response, arguments)?;
    Ok(())
}

fn segment(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            use std::fmt::Write;
            write!(encoded, "%{byte:02X}").expect("String write");
        }
    }
    encoded
}

fn message(message: impl std::fmt::Display) {
    if safeyolo_proxy::operator_output::json_requested() {
        println!("{}", json!({"message":message.to_string()}));
    } else {
        println!("{message}");
    }
}

fn show_services(value: &Value, arguments: &[String]) -> Result<(), Error> {
    use safeyolo_proxy::operator_output::{field, json, json_requested, rows, text};
    if json_requested() {
        return json(value);
    }
    if let Some(reload) = value.get("catalogue_reload") {
        field("Catalogue reload", &reload["status"]);
        if let Some(at) = reload["attempted_at"].as_f64()
            && let Ok(at) =
                time::OffsetDateTime::from_unix_timestamp_nanos((at * 1_000_000.) as i128)
        {
            field("Last attempt (UTC)", &json!(at.to_string()));
        }
        println!("{}", text(&reload["reason"]));
        for problem in reload["problems"].as_array().into_iter().flatten() {
            if let Some(source) = problem["source"].as_str() {
                println!(
                    "  {}: {}",
                    safeyolo_proxy::operator_output::path(Path::new(source)),
                    text(&problem["reason"])
                );
            } else {
                println!("  {}", text(&problem["reason"]));
            }
        }
        if reload["status"] == "rejected" {
            println!("{}", cli_spec::template("services", "reload_recovery", &[]));
        }
    }
    let action = arguments.first().map(String::as_str).unwrap_or("");
    if action == "authorize" {
        let fields = options(&arguments[3..])?;
        let credential = fields
            .get("--credential")
            .map(|name| format!(" with {name}"))
            .unwrap_or_default();
        let host = fields
            .get("--host")
            .map(|host| format!(" at {host}"))
            .unwrap_or_default();
        println!(
            "{}",
            cli_spec::template(
                "services",
                "authorized",
                &[
                    ("agent", &arguments[1]),
                    ("service", &arguments[2]),
                    (
                        "capability",
                        fields.get("--capability").ok_or("capability unavailable")?
                    ),
                    ("credential", &credential),
                    ("host", &host)
                ]
            )
        );
        if let Some(endpoints) = value["endpoints"].as_object() {
            for (name, endpoint) in endpoints {
                if let (Some(origin), Some(credential)) =
                    (endpoint["origin"].as_str(), endpoint["credential"].as_str())
                {
                    println!(
                        "{}",
                        cli_spec::template(
                            "services",
                            "endpoint",
                            &[
                                ("name", name),
                                ("origin", origin),
                                ("credential", credential)
                            ]
                        )
                    );
                }
            }
        }
        if let Some(caps) = value["capabilities"]
            .as_array()
            .filter(|caps| caps.len() > 1)
        {
            let joined = caps
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            println!("Active capabilities: {joined}");
        }
        if let Some(replaced) = value["replaced_capabilities"]
            .as_array()
            .filter(|replaced| !replaced.is_empty())
        {
            let joined = replaced
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            println!("Replaced active capability: {joined} (use --add to keep both).");
        }
        if fields.contains_key("--allow-agent-egress") {
            println!("{}", cli_spec::template("services", "host_network", &[]));
        }
    } else if action == "revoke" {
        println!(
            "{}",
            cli_spec::template(
                "services",
                "revoked",
                &[("agent", &arguments[1]), ("service", &arguments[2])]
            )
        );
    } else if let Some(services) = value["services"].as_array() {
        if services.is_empty() {
            println!("{}", cli_spec::template("services", "empty", &[]));
        } else {
            let entries = services.iter().map(|service| {
                let definition = service.get("definition").unwrap_or(service);
                json!({"name":definition["name"], "capabilities":definition["capabilities"].as_object().map(|values| values.keys().cloned().collect::<Vec<_>>().join(", ")),
                    "source":if service["source"].as_str().is_some_and(|source| source.contains("builtin-services")) {"Bundled definition"} else {"Operator definition"}})
            }).collect::<Vec<_>>();
            rows(
                &entries,
                &[
                    ("SERVICE", "name"),
                    ("CAPABILITIES", "capabilities"),
                    ("SOURCE", "source"),
                ],
            );
        }
    } else if let Some(services) = value["services"].as_object() {
        let agent = value["agent"]
            .as_str()
            .or_else(|| arguments.get(1).map(String::as_str))
            .unwrap_or("selected agent");
        if services.is_empty() {
            println!(
                "{}",
                cli_spec::template("services", "no_access", &[("agent", agent)])
            );
        } else {
            let entries = services.iter().map(|(name, grant)| {
                let capability = grant["capabilities"]
                    .as_array()
                    .filter(|caps| caps.len() > 1)
                    .map(|caps| {
                        Value::String(
                            caps.iter()
                                .filter_map(Value::as_str)
                                .collect::<Vec<_>>()
                                .join(", "),
                        )
                    })
                    .unwrap_or_else(|| grant["capability"].clone());
                json!({"service":name,"capability":capability,
                "credential":grant["credential"].as_str().filter(|value| !value.is_empty()).unwrap_or("none"), "account":grant["account"].as_str().unwrap_or("default"),
                "destination":grant["host"]})
            }).collect::<Vec<_>>();
            let credential_free = entries.iter().all(|entry| entry["credential"] == "none");
            rows(
                &entries,
                if credential_free {
                    &[
                        ("SERVICE", "service"),
                        ("CAPABILITY", "capability"),
                        ("DESTINATION", "destination"),
                    ][..]
                } else {
                    &[
                        ("SERVICE", "service"),
                        ("CAPABILITY", "capability"),
                        ("CREDENTIAL", "credential"),
                        ("ACCOUNT", "account"),
                    ][..]
                },
            );
            for (name, grant) in services {
                if let Some(endpoints) = grant["endpoints"].as_object() {
                    for (endpoint, details) in endpoints {
                        println!(
                            "{}",
                            cli_spec::template(
                                "services",
                                "endpoint",
                                &[
                                    ("name", &format!("{name} / {endpoint}")),
                                    ("origin", &text(&details["origin"])),
                                    ("credential", &text(&details["credential"])),
                                ]
                            )
                        );
                    }
                }
            }
        }
    } else if let Some(definition) = value.get("definition") {
        println!(
            "{}",
            cli_spec::template("services", "accepted_definition", &[])
        );
        let name = text(&definition["name"]);
        if let Some(description) = definition["description"]
            .as_str()
            .filter(|description| !description.is_empty())
        {
            println!(
                "{}",
                cli_spec::template(
                    "services",
                    "description",
                    &[
                        ("service", &name),
                        ("description", &text(&json!(description)))
                    ]
                )
            );
        } else {
            println!("{name}");
        }
        if let Some(source) = value["source"].as_str() {
            println!(
                "{}",
                cli_spec::template(
                    "services",
                    "source",
                    &[(
                        "source",
                        &safeyolo_proxy::operator_output::path(Path::new(source))
                    )]
                )
            );
        }
        if let Some(provider) = value["provider"].as_str() {
            println!(
                "{}",
                cli_spec::template(
                    "services",
                    "provider",
                    &[
                        ("destination", &text(&definition["default_host"])),
                        ("provider", &text(&json!(provider)))
                    ]
                )
            );
        }
        if let Some(endpoints) = definition["endpoints"].as_object() {
            for (name, endpoint) in endpoints {
                println!(
                    "{}",
                    cli_spec::template(
                        "services",
                        "endpoint",
                        &[
                            ("name", name),
                            ("origin", &text(&endpoint["origin"])),
                            ("credential", &text(&endpoint["credential"])),
                        ]
                    )
                );
            }
        } else if value["provider"].is_null() {
            field("Host", &definition["default_host"]);
        }
        if let Some(capabilities) = definition["capabilities"].as_object() {
            for (name, capability) in capabilities {
                if value["provider"].is_string() {
                    for route in capability["routes"].as_array().into_iter().flatten() {
                        let methods = route["methods"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .map(text)
                            .collect::<Vec<_>>()
                            .join(", ");
                        println!(
                            "{}",
                            cli_spec::template(
                                "services",
                                "provider_capability",
                                &[
                                    ("capability", &text(&json!(name))),
                                    ("methods", &methods),
                                    ("path", &text(&route["path"]))
                                ]
                            )
                        );
                    }
                } else if let Some(description) = capability["description"].as_str() {
                    println!(
                        "{}",
                        cli_spec::template(
                            "services",
                            "capability",
                            &[
                                ("capability", &text(&json!(name))),
                                ("description", &text(&json!(description)))
                            ]
                        )
                    );
                } else {
                    println!("  {}", text(&json!(name)));
                }
                for route in capability["routes"].as_array().into_iter().flatten() {
                    if let Some(endpoint) = route["endpoint"].as_str() {
                        let methods = route["methods"].as_array().map_or_else(
                            || text(&route["methods"]),
                            |methods| methods.iter().map(text).collect::<Vec<_>>().join(", "),
                        );
                        println!(
                            "{}",
                            cli_spec::template(
                                "services",
                                "endpoint_route",
                                &[
                                    ("service_endpoint", endpoint),
                                    ("methods", &methods),
                                    ("path", &text(&route["path"])),
                                ]
                            )
                        );
                    } else if value["provider"].is_null() {
                        let methods = route["methods"].as_array().map_or_else(
                            || text(&route["methods"]),
                            |methods| methods.iter().map(text).collect::<Vec<_>>().join(", "),
                        );
                        println!("    {} {}", methods, text(&route["path"]));
                    }
                }
            }
        }
        for route in definition["risky_routes"].as_array().into_iter().flatten() {
            let label = route["name"]
                .as_str()
                .or(route["description"].as_str())
                .or(route["path"].as_str())
                .or(route["group"].as_str())
                .unwrap_or("selected route group");
            println!(
                "{}",
                cli_spec::template(
                    "services",
                    "risky_route",
                    &[("route", &text(&json!(label)))]
                )
            );
        }
    } else {
        for (label, key) in [
            ("Status", "status"),
            ("Agent", "agent"),
            ("Service", "service"),
            ("Capability", "capability"),
            ("Effect", "effect"),
            ("Next action", "next_action"),
        ] {
            field(label, &value[key]);
        }
    }
    Ok(())
}

fn show_host_assessment(value: &Value, source: &str, grant: &str) -> Result<(), Error> {
    use safeyolo_proxy::operator_output::{path, text};
    println!(
        "{}",
        cli_spec::template(
            "host",
            "assessment",
            &[
                ("target", &text(&value["target_id"])),
                ("grant", grant),
                ("source", &path(Path::new(source)))
            ]
        )
    );
    let effective = &value["effective_authority"];
    if let Some(operations) = effective["native_authority"]["execution_ceilings"].as_object() {
        for (name, execution) in operations {
            if operations.len() > 1 {
                println!("  Operation: {}", text(&json!(name)));
            }
            let paths = |key| {
                execution["filesystem"][key]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(text)
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let read = paths("read");
            let write = paths("write");
            let files = format!(
                "{}{}",
                if read.is_empty() {
                    "no reads".into()
                } else {
                    format!("read {read}")
                },
                if write.is_empty() {
                    "; no writes".into()
                } else {
                    format!("; read/write {write}")
                }
            );
            println!(
                "{}",
                cli_spec::template("host", "files", &[("files", &files)])
            );
            if execution["network"].as_object().is_some_and(|network| {
                network
                    .values()
                    .all(|value| value.is_null() || value.as_array().is_some_and(Vec::is_empty))
            }) {
                println!("{}", cli_spec::template("host", "network_none", &[]));
            } else {
                println!("  Network ceiling:");
                safeyolo_proxy::operator_output::evidence(&execution["network"], 4);
            }
            for key in ["broader", "delegated_services"] {
                if execution[key]
                    .as_array()
                    .is_some_and(|items| !items.is_empty())
                {
                    println!("  {}:", key.replace('_', " "));
                    safeyolo_proxy::operator_output::evidence(&execution[key], 4);
                }
            }
        }
    }
    let effects = |key: &str| {
        effective["model"]["direct"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|direct| direct[key].as_array().into_iter().flatten())
            .map(text)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(", ")
    };
    let persistent = effects("persistent_effects");
    let unresolved = effects("unresolved_effects");
    let history = effective["known_persistent_effects"].as_array();
    println!(
        "{}",
        cli_spec::template(
            "host",
            if history.is_none_or(Vec::is_empty) {
                "no_history"
            } else {
                "persistent"
            },
            &[(
                "effects",
                if persistent.is_empty() {
                    "none declared"
                } else {
                    &persistent
                }
            )]
        )
    );
    println!(
        "{}",
        cli_spec::template(
            "host",
            "unresolved",
            &[(
                "effects",
                if unresolved.is_empty() {
                    "none reported for the selected operation"
                } else {
                    &unresolved
                }
            )]
        )
    );
    for effect in history.into_iter().flatten() {
        println!(
            "{}",
            cli_spec::template(
                "host",
                "recorded_effect",
                &[
                    (
                        "effects",
                        &format!(
                            "{}; scopes {}",
                            effect["effects"]
                                .as_array()
                                .into_iter()
                                .flatten()
                                .map(text)
                                .collect::<Vec<_>>()
                                .join(", "),
                            serde_json::to_string(&effect["scopes"])?
                        )
                    ),
                    ("at", &text(&effect["observed_at"]))
                ]
            )
        );
    }
    if let Some(operations) =
        value["full_proposed_authority"]["native_authority"]["execution_ceilings"].as_object()
    {
        for execution in operations.values() {
            let writes = execution["filesystem"]["write"]
                .as_array()
                .into_iter()
                .flatten()
                .map(text)
                .collect::<Vec<_>>();
            for write in &writes {
                println!(
                    "{}",
                    cli_spec::template(
                        "host",
                        "proposed_files",
                        &[("files", &format!("read/write {write}"))]
                    )
                );
            }
            if !writes.is_empty() {
                println!("{}", cli_spec::template("host", "persistence", &[]));
                println!("{}", cli_spec::template("host", "file_quota", &[]));
            }
        }
    }
    println!("{}", cli_spec::template("host", "assessment_limit", &[]));
    Ok(())
}
