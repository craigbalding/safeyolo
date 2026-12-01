//! Native host credential setup and the existing operator service operations.

use std::{
    collections::BTreeMap,
    io::{IsTerminal, Read, Write},
    path::Path,
    time::Duration,
};

use hyper::Method;
use safeyolo_proxy::{
    Error,
    credentials::{self, Credential, ExternalReference, Secret},
    native_config,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

pub const CREDENTIAL_HELP: &str = "safeyolo [--instance-dir PATH] credentials init [--storage local|passphrase] [--passphrase-file FILE]\nsafeyolo [--instance-dir PATH] credentials refresh-host-task BINDING\nsafeyolo [--instance-dir PATH] credentials import-client NAME --client codex|claude --auth-file FILE [--expires-at TIME] [--storage local|passphrase] [--passphrase-file FILE]\nsafeyolo [--instance-dir PATH] credentials import-codex NAME --agent AGENT --auth-file FILE [--scope persistent|run] [--expires-at TIME] [--storage local|passphrase] [--passphrase-file FILE]\nsafeyolo [--instance-dir PATH] credentials add NAME [--type bearer|api_key|oauth2] [--value-file FILE | --value-env NAME | --stdin] [--storage local|passphrase] [--passphrase-file FILE]\nsafeyolo [--instance-dir PATH] credentials add NAME --type oauth2 --value-file FILE --refresh-token-file FILE --token-url URL [--client-id ID] [--client-secret-file FILE] [--expires-at TIME]\nsafeyolo [--instance-dir PATH] credentials reference NAME --provider onepassword --reference op://VAULT/ITEM/FIELD [--type bearer|api_key] [--storage local|passphrase] [--passphrase-file FILE]\nsafeyolo [--instance-dir PATH] credentials provider --executable /absolute/host/path/to/op\nsafeyolo [--instance-dir PATH] credentials approve FINGERPRINT --destination HOST\nsafeyolo [--instance-dir PATH] credentials unlock [--passphrase-file FILE]\nsafeyolo [--instance-dir PATH] credentials lock\nsafeyolo [--instance-dir PATH] credentials list [--passphrase-file FILE]\nsafeyolo [--instance-dir PATH] credentials remove NAME [--passphrase-file FILE]\n\nInstallation creates no credential storage. The first valid write asks for local random-key storage or passphrase protection; scripts must select --storage. Use credentials init when another operation creates its own secret, such as a host task signing key. Init prepares storage without adding a placeholder credential. Existing storage keeps its selected type. Passphrase writes explicitly unlock the current proxy; offline writes require credentials unlock after proxy start. Unlock lasts until credentials lock or proxy restart. CLI reads and writes require the passphrase again; use a hidden terminal prompt or --passphrase-file, never a passphrase argument. 1Password references keep secret values in 1Password; reference metadata uses the selected local store.\n\nWith no value source, add prompts without echo, or reads piped stdin. Values never appear in output or argv. Metadata shows names, types and external references. refresh-host-task updates only the retained task credential expiry to the current adopted grant, authority freshness and maximum age. It preserves the signing key and original enrolment, and starts no target work. Expired/revoked grants require their existing policy owner; this command cannot renew them. The host stores encrypted local values; external values are read only after request authorization and approval. Provider authentication stays in the host environment. If credential policy requires approval, inspect services approvals and approve its fingerprint for the reported destination; this is separate from a service risk grant. Restart the proxy after changing its configured provider executable.\n\nimport-codex authorizes an explicitly selected host subscription login for one agent. The default scope is persistent until expiry, replacement or removal. --scope run requires the current verified sandbox run. Codex manages renewal; the proxy records verified replacements in the encrypted vault. Provision the client login through your existing trusted workflow.\n\nimport-client stores a selected host subscription for the services gateway and its host-owned renewal. It does not copy a provider login or grant service access. Configure the native client with its scoped gateway token. The selected host file stays unchanged; after a rotating refresh, a client using the old file may need to sign in again.";

pub const SERVICE_HELP: &str = "safeyolo services generate OPENAPI_OR_HOST_PACKAGE_FILE\nsafeyolo services check DEFINITION_OR_HOST_PACKAGE_FILE\nsafeyolo services check HOST_PACKAGE_FILE GENERATED_PROJECTIONS_FILE\nsafeyolo services assess-host TARGET_CONFIG_JSON ISSUER_ID GRANT_ID [--proposed-grant FILE] [--known-effects FILE]\nOffline generate/check use the current definition loader. They do not activate definitions or grant access.\n\nsafeyolo [--instance-dir PATH] services list\nsafeyolo [--instance-dir PATH] services show NAME\nsafeyolo [--instance-dir PATH] services authorize AGENT SERVICE --capability NAME [--credential NAME] [--account NAME] [--host HOST] [--allow-host-network]\nsafeyolo [--instance-dir PATH] services authorized AGENT\nsafeyolo [--instance-dir PATH] services revoke AGENT SERVICE\nsafeyolo [--instance-dir PATH] services bind AGENT SERVICE CAPABILITY --bindings FILE\nsafeyolo [--instance-dir PATH] services approvals\nsafeyolo [--instance-dir PATH] services approve AGENT SERVICE METHOD PATH [--lifetime once|session|remembered]\nsafeyolo [--instance-dir PATH] services grants\nsafeyolo [--instance-dir PATH] services revoke-grant ID\n\nlist/show read the running gateway's accepted catalogue. Operator definitions override builtins with the same name. authorize selects its capability, credential reference and account; --host maps the destination (default: the definition's host). --allow-host-network explicitly permits host-wide network access; service access remains agent-scoped; existing credential policy still applies. Credential-free services omit --credential. authorized shows only this agent's minted gateway credential and scope. bind approves contract values; approve permits a risky route. Neither replaces service authorization. Revocation removes access and keeps the credential for other uses.";

fn options(arguments: &[String]) -> Result<BTreeMap<&str, &str>, Error> {
    let mut fields = BTreeMap::new();
    let mut arguments = arguments.iter();
    while let Some(key) = arguments.next() {
        if !key.starts_with("--") {
            return Err("expected a named option".into());
        }
        let value = if matches!(key.as_str(), "--stdin" | "--allow-host-network") {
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
    read_secret(fields, "Credential value: ")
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
        eprint!("{prompt}");
        std::io::stderr().flush()?;
        if safeyolo_proxy::terminal_input::read_line(&mut value)? == 0 {
            return Err("secret input cancelled".into());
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
        let value = read_secret(&BTreeMap::new(), "Storage passphrase: ")?;
        if creating {
            let confirmation = read_secret(&BTreeMap::new(), "Confirm storage passphrase: ")?;
            if value.expose_secret() != confirmation.expose_secret() {
                return Err("passphrases do not match; storage was not created".into());
            }
        }
        value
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
        None if std::io::stdin().is_terminal() => loop {
            eprintln!("Local storage keeps an encryption key on this host and is available after proxy restart. Passphrase storage needs an explicit credentials unlock after every proxy restart; each CLI read/write asks again. Neither choice signs a coding client in or adds credentials. 1Password references remain in 1Password; only their reference metadata uses this store.");
            eprint!("Choose credential storage [local / passphrase / q: cancel]: ");
            std::io::stderr().flush()?;
            let mut answer = String::new();
            if safeyolo_proxy::terminal_input::read_line(&mut answer)? == 0 || answer.trim() == "q" {
                return Err("credential storage selection cancelled".into());
            }
            match answer.trim() {
                "local" => break Storage::Local,
                "passphrase" => break Storage::Passphrase,
                _ => eprintln!("Enter local, passphrase or q."),
            }
        },
        None => return Err("credential storage is not selected; repeat the write with --storage local or --storage passphrase, or use a terminal".into()),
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
            let passphrase = passphrase(fields, existing.is_none())?;
            let vault = if existing.is_none() {
                credentials::create_passphrase(data_dir, &passphrase)?
            } else {
                credentials::Vault::unlock_existing(data_dir.join("credentials.enc"), &passphrase)?
            };
            Ok(Some((vault, Some(passphrase))))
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
        message(
            "Host 1Password executable configured. Restart the proxy to activate it.".to_owned(),
        );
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
        show_services(&response)?;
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
        let (_, passphrase) =
            open_storage(data_dir, &fields, true)?.ok_or("credential storage unavailable")?;
        unlock_proxy_after_storage_write(config_path, &config, passphrase.as_ref()).await?;
        message(format!(
            "Credential storage is ready for {}. Existing credentials are preserved. Storage alone does not sign a client in; resume the import or operation that needs storage.",
            config_path.parent().unwrap_or(Path::new(".")).display()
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
        use safeyolo_proxy::subscription_login::{self, Client};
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
        message(format!(
            "Host subscription stored: {name}. Authorize its service separately; keep the provider login outside agent mounts. The gateway renews its vault copy. The selected host file stays unchanged; a client using that old refresh token may need to sign in again."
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
            message(
                "Credential storage unlocked for this proxy process. Restart or credentials lock requires another explicit unlock.",
            );
        } else {
            super::admin(
                config_path,
                "/admin/credentials/unlock",
                Method::DELETE,
                Value::Null,
                Duration::from_secs(5),
            )
            .await?;
            message("Credential storage locked.".to_owned());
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
        message(format!(
            "Codex login authorized for {agent}; remove credential {name} to revoke it. Existing credential and network rules still apply."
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
                    "Credential storage is not configured for this instance. The first credentials add or import selects storage; listing creates nothing."
                );
            } else if let Some(rows) = metadata.as_array() {
                if rows.is_empty() {
                    println!("No stored credentials. Store or import one with credentials --help.");
                } else {
                    safeyolo_proxy::operator_output::rows(
                        rows,
                        &[
                            ("NAME", "name"),
                            ("TYPE", "type"),
                            ("EXPIRES", "expires_at"),
                        ],
                    );
                }
            }
        }
        [command, name, rest @ ..] if command == "remove" => {
            let fields = options(rest)?;
            validate_options(&fields, &["--passphrase-file"])?;
            let Some((vault, _)) = open_storage(data_dir, &fields, false)? else {
                return Err("credential not found".into());
            };
            if !vault.remove(name)? {
                return Err("credential not found".into());
            }
            message(format!("Credential removed: {name}"));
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
                    "--storage",
                    "--passphrase-file",
                ]
            };
            validate_options(&fields, allowed)?;
            let kind = *fields.get("--type").unwrap_or(&"bearer");
            if !matches!(kind, "bearer" | "api_key" | "oauth2") {
                return Err("type must be bearer, api_key, or oauth2".into());
            }
            if name.is_empty() {
                return Err("credential name is required".into());
            }
            let mut record = if command == "reference" {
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
            record.client_secret = fields
                .get("--client-secret-file")
                .map(|path| file_secret(path))
                .transpose()?;
            record.token_url = fields.get("--token-url").map(|value| value.to_string());
            record.client_id = fields.get("--client-id").map(|value| value.to_string());
            record.expires_at = fields.get("--expires-at").map(|value| value.to_string());
            record.is_expired(time::OffsetDateTime::now_utc())?;
            store_credential(config_path, &config, data_dir, &fields, record).await?;
            message(format!("Credential stored: {name} (type={kind})"));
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
            )?;
            println!("{}", serde_json::to_string_pretty(&result)?);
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
            let service = catalogue["services"]
                .as_array()
                .and_then(|services| {
                    services
                        .iter()
                        .find(|service| service["definition"]["name"] == *name)
                })
                .ok_or("service is not loaded in the running catalogue")?;
            show_services(service)?;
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
                    "--allow-host-network",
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
            body["allow_host_network"] = json!(fields.contains_key("--allow-host-network"));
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
    show_services(&response)?;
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

fn show_services(value: &Value) -> Result<(), Error> {
    use safeyolo_proxy::operator_output::{field, json, json_requested, rows, text};
    if json_requested() {
        return json(value);
    }
    if let Some(services) = value["services"].as_array() {
        if services.is_empty() {
            println!("No services loaded in the running catalogue.");
        } else {
            let entries: Vec<_> = services
                .iter()
                .map(|service| service.get("definition").unwrap_or(service).clone())
                .collect();
            rows(&entries, &[("SERVICE", "name"), ("HOST", "default_host")]);
            println!("Inspect capabilities: safeyolo services show NAME");
        }
    } else if let Some(services) = value["services"].as_object() {
        if services.is_empty() {
            println!("No service access configured for this agent.");
        }
        for (name, grant) in services {
            println!(
                "{}: capability {}, credential {}, host {}",
                name,
                text(&grant["capability"]),
                text(&grant["credential"]),
                text(&grant["host"])
            );
        }
    } else if let Some(definition) = value.get("definition") {
        field("Service", &definition["name"]);
        field("Host", &definition["default_host"]);
        field("Description", &definition["description"]);
        if let Some(capabilities) = definition["capabilities"].as_object() {
            for (name, capability) in capabilities {
                print!("  {}", text(&json!(name)));
                if !capability["description"].is_null() {
                    print!(": {}", text(&capability["description"]));
                }
                println!();
            }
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
    println!("Use --json for complete access, bindings and catalogue details.");
    Ok(())
}
