//! Host-vault guidance composes existing import, service and setup operations.

use crate::{Error, coding_client, host_agents, host_platform};
use hyper::Method;
use serde_json::{Value, json};
use std::{
    io::IsTerminal,
    path::{Path, PathBuf},
    time::Duration,
};

pub(crate) fn client(agent: &host_agents::Agent) -> Result<&'static str, Error> {
    let configured = Path::new(
        agent
            .host_script
            .as_deref()
            .ok_or("agent has no harness setup")?,
    )
    .canonicalize()?;
    crate::host_harness::installed(&host_platform::config_dir(), &configured)
        .map(|h| h.name)
        .ok_or_else(|| "agent auth supports shipped harness setup scripts; inspect this agent's configured harness".into())
}

fn home(agent: &host_agents::Agent) -> PathBuf {
    host_platform::config_dir()
        .join("agents")
        .join(&agent.name)
        .join("home")
}

async fn admin(path: &str, method: Method, body: Value) -> Result<Value, Error> {
    crate::native_client::admin(
        &host_platform::config_path(),
        path,
        method,
        body,
        Duration::from_secs(5),
    )
    .await
}

async fn binding(agent: &host_agents::Agent, client: &str) -> Result<Value, Error> {
    let mut response = admin(
        &format!(
            "/admin/agents/{}/services",
            crate::coord_tools::segment(&agent.name)
        ),
        Method::GET,
        Value::Null,
    )
    .await?;
    let row = &response["services"][client];
    let result = if row.is_null() {
        Value::Null
    } else {
        json!({"service":client,"capability":row["capability"],"credential":row["credential"],"account":row["account"],"host":row["host"]})
    };
    crate::credentials::wipe_json(&mut response);
    Ok(result)
}

pub(crate) async fn report(agent: &host_agents::Agent) -> Result<Value, Error> {
    let current = host_agents::refresh(agent)?;
    let agent = &current;
    let client = client(agent)?;
    if client == "pi" {
        return Ok(
            json!({"agent":agent.name,"agent_id":agent.id,"root":host_platform::config_dir(),"client":client,
            "configuration":"client","provider_validity":"unknown","client_use":"not_observed",
            "authorization":{"state":"client_managed"},"vault":{"availability":"not_required"},
            "next_action":format!("{} agent launch --name {}",crate::host_lifecycle::current_instance_command()?,crate::host_lifecycle::shell_quote(&agent.name)),
            "recovery":"Pi retains provider settings and authentication in its own home. Use Pi's /login or auth check for the selected provider. Automatic host-vault setup is not available."}),
        );
    }
    let selected = coding_client::selected(&home(agent), client)?;
    let authorization = binding(agent, client).await;
    let mut vault = admin("/admin/credentials/status", Method::GET, Value::Null)
        .await
        .unwrap_or_else(|_| json!({"availability":"unavailable"}));
    let credential = authorization
        .as_ref()
        .ok()
        .and_then(|row| row["credential"].as_str());
    let account = vault["credentials"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["name"].as_str() == credential))
        .cloned()
        .unwrap_or(Value::Null);
    if let Some(vault) = vault.as_object_mut() {
        vault.remove("credentials");
    }
    Ok(json!({
        "agent":agent.name,"agent_id":agent.id,"root":host_platform::config_dir(),"client":client,
        "configuration":if selected {"host-vault"} else {"client"},
        "retained_guest_auth":coding_client::conflicts(&home(agent),client)?,
        "authorization":match authorization {Ok(row)=>json!({"state":if row.is_null(){"absent"}else{"configured"},"binding":row}),Err(_)=>json!({"state":"unavailable"})},
        "vault":vault,"selected_account":account,
        "local_login":crate::subscription_login::inspect(&home(agent).join(if client=="codex" {".codex/auth.json"} else {".claude/.credentials.json"}), if client=="codex" {crate::subscription_login::Client::Codex} else {crate::subscription_login::Client::Claude}),
        "provider_validity":"unknown","client_use":"not_observed",
        "next_action":format!("{} agent launch --name {}",crate::host_lifecycle::current_instance_command()?,crate::host_lifecycle::shell_quote(&agent.name)),
        "recovery":"Inspect approvals for this agent separately. After gateway changes or proxy restart, stop/relaunch the client to fetch a new scoped token; inspect prior task effects before retrying."
    }))
}

#[derive(Default)]
pub(crate) struct Options {
    mode: Option<String>,
    credential: Option<String>,
    auth_file: Option<PathBuf>,
    storage: Option<String>,
    passphrase: Option<PathBuf>,
    authorize: bool,
    remove: bool,
}

fn parse(arguments: &[String]) -> Result<Options, Error> {
    let mut options = Options::default();
    let mut args = arguments.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => {}
            "--authorize" => options.authorize = true,
            "--remove-guest-auth" => options.remove = true,
            "--authentication" | "--auth" | "--credential" | "--auth-file" | "--storage"
            | "--passphrase-file" => {
                let value = args
                    .next()
                    .ok_or_else(|| format!("{arg} needs a value"))?
                    .clone();
                let duplicate = match arg.as_str() {
                    "--authentication" | "--auth" => options.mode.replace(value).is_some(),
                    "--credential" => options.credential.replace(value).is_some(),
                    "--auth-file" => options.auth_file.replace(value.into()).is_some(),
                    "--storage" => options.storage.replace(value).is_some(),
                    _ => options.passphrase.replace(value.into()).is_some(),
                };
                if duplicate {
                    return Err(format!("{arg} supplied twice").into());
                }
            }
            _ => return Err(format!("unknown authentication option: {arg}").into()),
        }
    }
    if options
        .mode
        .as_deref()
        .is_some_and(|mode| !matches!(mode, "client" | "host-vault"))
    {
        return Err("authentication must be client or host-vault".into());
    }
    if options.mode.as_deref() != Some("host-vault")
        && (options.auth_file.is_some()
            || options.credential.is_some()
            || options.authorize
            || options.remove
            || options.storage.is_some()
            || options.passphrase.is_some())
    {
        return Err(
            "import, authorization and removal options require --authentication host-vault".into(),
        );
    }
    if (options.storage.is_some() || options.passphrase.is_some()) && options.auth_file.is_none() {
        return Err(
            "storage options require --auth-file; use credentials unlock separately".into(),
        );
    }
    if options.auth_file.is_some() && options.credential.is_none() {
        return Err("--auth-file requires --credential NAME to select its stored account".into());
    }
    if options.authorize && options.credential.is_none() {
        return Err("--authorize requires --credential NAME".into());
    }
    Ok(options)
}

fn host_input(agent: &host_agents::Agent, path: &Path) -> Result<PathBuf, Error> {
    host_agents::refresh(agent)?;
    let path = path.canonicalize().map_err(|_|"host login file is unavailable; complete the native client's host login, then select its file")?;
    let mut shares = vec![host_platform::config_dir().join("agents").canonicalize()?];
    for shared in host_agents::list()? {
        if let Some(folder) = &shared.folder {
            match Path::new(folder).canonicalize() {
                Ok(folder) => shares.push(folder),
                // An absent saved share cannot contain this existing input.
                Err(error) if error.kind()==std::io::ErrorKind::NotFound => {},
                Err(_) => return Err("could not inspect a configured guest share; host-only login custody is unknown".into()),
            }
        }
        for mount in &shared.mounts {
            shares.push(crate::host_boot::mount(mount)?.0);
        }
    }
    if shares.iter().any(|share| path.starts_with(share)) {
        return Err("selected provider login is guest-visible; choose a host login outside the agent home and workspace/mounts".into());
    }
    if !path.is_file() {
        return Err("select a regular host login file".into());
    }
    Ok(path)
}

async fn apply(agent: &host_agents::Agent, options: Options) -> Result<(), Error> {
    let directory = host_platform::config_dir().join("agents").join(&agent.name);
    let _lock = tokio::task::spawn_blocking(move || {
        crate::host_lifecycle::SetupLock::acquire_in(&directory, None)
    })
    .await??;
    let current = host_agents::refresh(agent)?;
    if current.host_script != agent.host_script
        || current.folder != agent.folder
        || current.mounts != agent.mounts
    {
        return Err(
            "agent configuration changed; inspect agent auth NAME --json before applying again"
                .into(),
        );
    }
    if crate::host_lifecycle::runtime(&current).await?["runtime_state"] != "stopped" {
        return Err("stop this agent before changing its authentication; current configuration and client are unchanged".into());
    }
    let client = client(&current)?;
    if client == "pi" {
        return Err("Pi retains provider settings and authentication in its own home. Use Pi's /login or auth check for the selected provider; automatic agent auth changes are not available".into());
    }
    let mode = options
        .mode
        .as_deref()
        .ok_or("select --authentication client or host-vault")?;
    let source = options
        .auth_file
        .as_deref()
        .map(|path| host_input(&current, path))
        .transpose()?;
    // Saved client configuration is the return point. A later failure never
    // replays an import, authorization or client request on the operator's behalf.
    coding_client::configure(&home(&current), client, mode, options.remove)?;
    host_agents::remember_authentication(&current, mode, &_lock).await?;
    crate::host_boot::setup(&current, None, Some(false)).await?;
    if let Some(source) = source {
        let mut command =
            tokio::process::Command::new(host_platform::config_dir().join("bin/safeyolo"));
        command
            .arg("--config")
            .arg(host_platform::config_path())
            .args([
                "credentials",
                "import-client",
                options.credential.as_deref().unwrap(),
                "--client",
                client,
                "--auth-file",
            ])
            .arg(source);
        if let Some(storage) = options.storage {
            command.args(["--storage", &storage]);
        }
        if let Some(passphrase) = options.passphrase {
            command.arg("--passphrase-file").arg(passphrase);
        }
        // Inherit the terminal for the existing hidden passphrase/storage prompt.
        // The import owner reports metadata only, never credential values.
        if !command
            .stdout(std::process::Stdio::null())
            .kill_on_drop(true)
            .status()
            .await?
            .success()
        {
            return Err("client configuration saved; import did not report success. Inspect credentials list before choosing another explicit import. No service authorization was attempted".into());
        }
    }
    if options.authorize {
        let credential = options
            .credential
            .ok_or("--authorize requires --credential NAME")?;
        let observed = binding(&current, client).await?;
        if observed["capability"] != "inference" || observed["credential"] != credential {
            let mut result = admin(&format!("/admin/agents/{}/services",crate::coord_tools::segment(&current.name)),Method::POST,json!({"service":client,"capability":"inference","credential":credential})).await
                .map_err(|_|"configuration/import may be saved; service authorization did not report success. Inspect agent auth NAME --json before another authorization; do not infer a grant from import")?;
            crate::credentials::wipe_json(&mut result);
        }
    }
    Ok(())
}

pub(crate) enum HostSelection {
    Selected(Options),
    Back,
    Cancelled,
}

/// Saved authority is only used to resume the appropriate selection screen.
/// ready() checks the running consumer before any coding-agent launch.
pub(crate) fn saved_host_binding(agent: &host_agents::Agent, client: &str) -> Result<bool, Error> {
    let policy = crate::policy::Policy::from_native_path(&host_agents::policy_path()?)?;
    Ok(policy.service_credential(&agent.name, client).is_some())
}

fn display_client(client: &str) -> &str {
    if client == "claude" {
        "Claude"
    } else {
        "Codex"
    }
}

async fn metadata() -> Result<Value, Error> {
    if let Ok(status) = admin("/admin/credentials/status", Method::GET, Value::Null).await {
        return Ok(status);
    }
    let data = crate::native_config::read(&host_platform::config_path())?.data_dir();
    let availability = match crate::credentials::storage(&data)? {
        None => "absent",
        Some(_) if !data.join("credentials.enc").is_file() => "unavailable",
        Some(crate::credentials::Storage::Passphrase) => "locked",
        Some(crate::credentials::Storage::Local) => {
            let records = crate::credentials::open_existing(&data)?
                .map(|vault| vault.metadata())
                .transpose()?;
            return Ok(json!({"availability":"available", "credentials":records}));
        }
    };
    Ok(json!({"availability":availability,"credentials":Value::Null}))
}

pub(crate) async fn codex_adoption_recorded(agent: &host_agents::Agent) -> bool {
    let Ok(status) = metadata().await else {
        return false;
    };
    status["credentials"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|entry| {
            entry["codex"]["agent_id"] == agent.id
                && entry["codex"]["run_id"].is_null()
                && (entry["expires_at"].is_null()
                    || entry["expires_at"].as_str().is_some_and(|expiry| {
                        time::OffsetDateTime::parse(
                            expiry,
                            &time::format_description::well_known::Rfc3339,
                        )
                        .is_ok_and(|expiry| expiry > time::OffsetDateTime::now_utc())
                    }))
        })
}

/// Inspect actual sources before asking for a credential name or creating an
/// agent. This selection grants nothing; apply/authorize revalidate later.
pub(crate) async fn select_host(client: &str) -> Result<HostSelection, Error> {
    use crate::{cli_spec, terminal_input};
    let kind = if client == "claude" {
        crate::subscription_login::Client::Claude
    } else {
        crate::subscription_login::Client::Codex
    };
    println!(
        "{}",
        cli_spec::template(
            "credentials",
            "host_title",
            &[("client", display_client(client))]
        )
    );
    let status = metadata().await?;
    let mut entries = status["credentials"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|entry| entry["subscription_client"] == client)
        .cloned()
        .collect::<Vec<_>>();
    entries.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    let host_home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
    let host_file = if client == "claude" {
        host_home.join(".claude/.credentials.json")
    } else {
        std::env::var_os("CODEX_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| host_home.join(".codex"))
            .join("auth.json")
    };
    let found = crate::subscription_login::inspect(&host_file, kind)["state"] == "found";
    if crate::credential_source::preference(&host_platform::config_path())?
        == Some(crate::native_config::CredentialSource::Onepassword)
    {
        println!(
            "{}",
            cli_spec::template(
                "credentials",
                "subscription_source",
                &[("client", display_client(client))]
            )
        );
    }
    let selected = if entries.is_empty() && !found {
        let readable = match status["availability"].as_str() {
            Some("locked") => {
                println!("{}", cli_spec::template("credentials", "locked", &[]));
                false
            }
            Some("unavailable") => {
                println!(
                    "{}",
                    cli_spec::template("credentials", "host_unavailable", &[])
                );
                false
            }
            _ => true,
        };
        println!(
            "{}",
            cli_spec::template(
                "credentials",
                if readable {
                    "host_absent"
                } else {
                    "host_sources_unknown"
                },
                &[]
            )
        );
        let choice = cli_spec::choose("credentials", "host_absent", &[], None)?;
        match choice.as_deref() {
            Some("b") => return Ok(HostSelection::Back),
            Some("f") => None,
            _ => return Ok(HostSelection::Cancelled),
        }
    } else {
        for (index, entry) in entries.iter().enumerate() {
            println!(
                "  {}  {}  Subscription login",
                index + 1,
                crate::operator_output::text(&entry["name"])
            );
        }
        println!(
            "{}",
            cli_spec::template(
                "credentials",
                if found {
                    "host_import_found"
                } else {
                    "host_import_other"
                },
                &[]
            )
        );
        let mut keys = (1..=entries.len())
            .map(|number| number.to_string())
            .collect::<Vec<_>>();
        keys.extend(["i".into(), "b".into()]);
        let prompt = cli_spec::template(
            "credentials",
            "credential_prompt",
            &[("choices", &keys.join("/"))],
        );
        let choice = terminal_input::choice(
            &prompt,
            &keys.iter().map(String::as_str).collect::<Vec<_>>(),
            None,
            "Choose a displayed credential, i, b or q.",
        )?;
        match choice.as_deref() {
            None => return Ok(HostSelection::Cancelled),
            Some("b") => return Ok(HostSelection::Back),
            Some("i") => None,
            Some(number) => Some(
                entries[number.parse::<usize>()? - 1]["name"]
                    .as_str()
                    .ok_or("credential name unavailable")?
                    .to_owned(),
            ),
        }
    };
    let mut options = Options {
        mode: Some("host-vault".into()),
        ..Options::default()
    };
    if let Some(credential) = selected {
        options.credential = Some(credential);
    } else {
        let source = if found {
            host_file
        } else {
            let Some(source) =
                terminal_input::prompt(&cli_spec::template("credentials", "host_file", &[]))?
            else {
                return Ok(HostSelection::Cancelled);
            };
            if source == "q" {
                return Ok(HostSelection::Cancelled);
            }
            PathBuf::from(source)
        };
        let observed = crate::subscription_login::inspect(&source, kind);
        if observed["state"] != "found" {
            return Err(cli_spec::template(
                "credentials",
                "unsupported_login",
                &[("client", display_client(client))],
            )
            .into());
        }
        let default = format!("{client}-main");
        let Some(name) = terminal_input::prompt(&cli_spec::template(
            "credentials",
            "import_name_prompt",
            &[("default", &default)],
        ))?
        else {
            return Ok(HostSelection::Cancelled);
        };
        if name == "q" {
            return Ok(HostSelection::Cancelled);
        }
        options.credential = Some(if name.is_empty() { default } else { name });
        options.auth_file = Some(source);
        println!(
            "{}",
            cli_spec::template("credentials", "import_consent", &[])
        );
        if cli_spec::choose("credentials", "import", &[], None)?.as_deref() != Some("y") {
            return Ok(HostSelection::Cancelled);
        }
    }
    Ok(HostSelection::Selected(options))
}

pub(crate) async fn authorize_selected(
    agent: &host_agents::Agent,
    selection: HostSelection,
    show_start: bool,
) -> Result<bool, Error> {
    use crate::cli_spec;
    let HostSelection::Selected(mut options) = selection else {
        return Ok(false);
    };
    let client = client(agent)?;
    let conflicts = coding_client::conflicts(&home(agent), client)?;
    if !conflicts.is_empty() {
        println!(
            "{}",
            cli_spec::template(
                "credentials",
                "retained_guest",
                &[("name", &agent.name), ("client", display_client(client))]
            )
        );
        loop {
            let answer = cli_spec::choose("credentials", "remove_guest", &[], None)?;
            match answer.as_deref() {
                Some("d") => {
                    for path in &conflicts {
                        println!("{}", crate::operator_output::text(&json!(path)));
                    }
                }
                Some("y") => {
                    options.remove = true;
                    break;
                }
                _ => {
                    println!("{}", cli_spec::template("credentials", "guest_kept", &[]));
                    return Ok(false);
                }
            }
        }
    }
    let credential = options
        .credential
        .as_deref()
        .ok_or("credential selection missing")?;
    println!(
        "{}",
        cli_spec::template(
            "credentials",
            "authorize",
            &[
                ("name", &agent.name),
                ("credential", credential),
                ("client", display_client(client))
            ]
        )
    );
    if cli_spec::choose("credentials", "authorize", &[], None)?.as_deref() != Some("y") {
        return Ok(false);
    }
    options.authorize = true;
    apply(agent, options).await?;
    println!(
        "{}",
        cli_spec::template(
            "credentials",
            if show_start {
                "authorized"
            } else {
                "authorized_launch"
            },
            &[
                ("name", &agent.name),
                (
                    "command",
                    &crate::host_lifecycle::current_instance_command()?
                )
            ]
        )
    );
    Ok(true)
}

pub(crate) async fn guide(agent: &host_agents::Agent, mode: &str) -> Result<(), Error> {
    if mode == "client" {
        return apply(
            agent,
            Options {
                mode: Some(mode.into()),
                ..Options::default()
            },
        )
        .await;
    }
    if coding_client::selected(&home(agent), client(agent)?)?
        && binding(agent, client(agent)?)
            .await
            .is_ok_and(|binding| !binding.is_null())
    {
        return Ok(());
    }
    let selection = select_host(client(agent)?).await?;
    authorize_selected(agent, selection, true).await?;
    Ok(())
}

pub(crate) async fn ready(agent: &host_agents::Agent) -> Result<(), Error> {
    let observed = report(agent).await?;
    if observed["configuration"] != "host-vault" {
        return Ok(());
    }
    if observed["vault"]["availability"] == "locked" {
        if crate::host_launch::input("Passphrase vault is locked. Type unlock for the existing hidden passphrase prompt, or Enter to return: ")?.as_deref() == Some("unlock") {
            let status = tokio::process::Command::new(host_platform::config_dir().join("bin/safeyolo"))
                .arg("--config").arg(host_platform::config_path()).args(["credentials","unlock"]).kill_on_drop(true).status().await?;
            if !status.success() { return Err("vault remains locked; configuration is saved. Run credentials unlock, then repeat launch for the same agent".into()); }
        } else { return Err("vault remains locked; configuration is saved. Run credentials unlock, then repeat launch for the same agent".into()); }
    } else if observed["vault"]["availability"] != "available" {
        return Err("credential storage is absent or unavailable; inspect agent auth NAME --json and complete the selected host import before relaunch".into());
    }
    if observed["authorization"]["state"] != "configured" {
        return Err("client configuration is saved; service authorization is absent or unavailable. Run agent auth NAME, then relaunch; import alone grants no access".into());
    }
    Ok(())
}

pub(crate) async fn run(arguments: &[String]) -> Result<i32, Error> {
    if arguments.is_empty() || arguments == ["--help"] {
        print!(
            "{}",
            crate::cli_spec::find(&["agent", "auth"])
                .expect("compiled command")
                .help()
        );
        return Ok(0);
    }
    let name = &arguments[0];
    let agent = host_agents::list()?
        .into_iter()
        .find(|agent| &agent.name == name)
        .ok_or("agent not found")?;
    let options = parse(&arguments[1..])?;
    let result = if options.mode.is_some() {
        apply(&agent, options).await
    } else if arguments.len() == 1 && !crate::operator_output::json_requested() {
        if !std::io::stdin().is_terminal() {
            return Err("use --json to inspect authentication, or select --authentication for noninteractive setup".into());
        }
        let client = client(&agent)?;
        if client == "pi" {
            println!(
                "Pi retains provider settings and authentication in its own home. Launch this agent and use Pi's /login or auth check for the selected provider. Automatic host-vault setup is not available."
            );
            return Ok(0);
        }
        if client == "codex" && agent.authentication.as_deref() == Some("client") {
            crate::host_launch::select_codex_login(&agent).await?;
            return Ok(0);
        }
        if crate::credential_source::select(&host_platform::config_path(), false)
            .await?
            .is_none()
        {
            return Ok(0);
        }
        let observed = crate::host_lifecycle::runtime(&agent).await?;
        let saved = if coding_client::selected(&home(&agent), client)? {
            "host-vault"
        } else {
            "client"
        };
        let authentication = if saved == "host-vault" {
            "host-held configuration saved"
        } else {
            "sandbox-held authentication"
        };
        println!(
            "{}",
            crate::cli_spec::template(
                "credentials",
                "auth_status",
                &[
                    ("name", &agent.name),
                    ("authentication", authentication),
                    (
                        "client",
                        if client == "claude" {
                            "Claude Code"
                        } else {
                            "Codex"
                        }
                    ),
                    (
                        "state",
                        crate::operator_output::text(&observed["runtime_state"]).as_str()
                    )
                ]
            )
        );
        let saved = if coding_client::selected(&home(&agent), client)? {
            "host-vault"
        } else {
            "client"
        };
        println!(
            "{}",
            crate::cli_spec::template(
                "launch",
                "authentication",
                &[("client", display_client(client))]
            )
        );
        let choice = crate::cli_spec::choose("launch", "authentication", &[], None)?;
        let mode = match choice.as_deref() {
            Some("1") => "host-vault",
            Some("2") => "client",
            _ => return Ok(0),
        };
        if mode == saved && mode == "client" {
            Ok(())
        } else {
            guide(&agent, mode).await?;
            if mode == "client" && client == "codex" {
                crate::host_launch::select_codex_login(&agent).await?;
            }
            Ok(())
        }
    } else {
        Ok(())
    };
    let mut ok = result.is_ok();
    let mut report = match report(&agent).await {
        Ok(report) => report,
        Err(_) => {
            ok = false;
            json!({"agent":agent.name,"agent_id":agent.id,"configuration":"unavailable","authorization":{"state":"unavailable"},"vault":{"availability":"unavailable"},"provider_validity":"unknown","client_use":"not_observed","error":"authentication state could not be read; inspect this agent's diagnostics before retrying"})
        }
    };
    report["ok"] = json!(ok);
    if let Err(error) = result {
        report["error"] = json!(crate::network_guard::sanitize_with_limit(
            &error.to_string(),
            usize::MAX
        ));
    }
    if !ok || crate::operator_output::json_requested() || arguments.len() != 1 {
        show(&report)?;
    }
    Ok(if ok { 0 } else { 1 })
}

fn show(report: &Value) -> Result<(), Error> {
    use crate::operator_output::{field, json, json_requested};
    if json_requested() {
        return json(report);
    }
    field("Instance", &report["root"]);
    field("Agent", &report["agent"]);
    field("Client", &report["client"]);
    field("Credential custody", &report["configuration"]);
    field("Local login file", &report["local_login"]["state"]);
    field("Local login kind", &report["local_login"]["kind"]);
    field("Recorded account", &report["local_login"]["account_id"]);
    if report["configuration"] == "host-vault" {
        field("Service authorization", &report["authorization"]["state"]);
        field("Credential store", &report["vault"]["availability"]);
        field(
            "Selected credential",
            &report["authorization"]["binding"]["credential"],
        );
        field(
            "Selected account",
            &report["selected_account"]["chatgpt_account_id"],
        );
    }
    println!(
        "Local file inspection and saved authorization do not verify provider authentication or a completed task."
    );
    field("Outcome", &report["ok"]);
    field("Error", &report["error"]);
    if let Some(command) = report["next_action"].as_str() {
        println!(
            "Next action: {}",
            crate::network_guard::sanitize_with_limit(command, usize::MAX)
        );
    }
    field("Recovery", &report["recovery"]);
    Ok(())
}
