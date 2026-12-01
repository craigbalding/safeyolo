//! First use composes the installed host, agent and operator operations.

use std::{
    io::{IsTerminal, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

use hyper::Method;
use serde_json::Value;

use crate::{Error, host_agents, host_boot, host_commands, host_lifecycle, host_platform};

pub(crate) const HELP: &str = "safeyolo [--instance-dir PATH] agent launch [WORKSPACE] [--name NAME] [--harness claude|codex] [--launcher LAUNCHER] [--authentication client|host-vault] [--dangerously-allow-unowned]
WORKSPACE reuses the named agent’s saved folder, or defaults to the current directory. An omitted harness reuses the saved
workspace/name binding. New agents default to Claude. Use --name to select between
multiple saved agents; --harness explicitly selects Claude or Codex.
Launch asks before host setup, workspace sharing and optional authentication copying,
then starts the installed services and opens the agent terminal. Choose host-vault to guide host import, selected service authorization and native configuration without guest token exports. Use agent auth NAME or agent auth NAME --json to return to that choice. Host-vault launches fetch a current scoped token; after invalidation stop/relaunch the client. For client-held authentication in a stopped Codex
agent, select a trusted subscription login to authorize before startup, or keep normal
login/approvals. The first import asks for credential storage. Passphrase storage
requires explicit unlock; installation asks no storage question. If the agent has no login, launch also copies the selected host file.
With default tmux bindings, press Ctrl-b then d to return here for approvals.
If you launched from an existing tmux session, press Ctrl-b twice then d instead.
Numbered requests use the existing inspect/approve/reject operations. Network approval is
agent-specific and reusable; credential approval offers current-run or instance-wide lifetimes.
Repeat launch keeps the same agent, home and workspace. Quit preserves the current sandbox state.
Use agent stop NAME when you want to stop that agent.";

#[derive(Default)]
struct Options {
    workspace: Option<PathBuf>,
    name: Option<String>,
    harness: Option<String>,
    authentication: Option<String>,
    launcher: Option<String>,
    allow_unowned: bool,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self, Error> {
        let mut options = Self::default();
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--name" | "--harness" | "--launcher" | "--authentication" => {
                    let value = args.next().ok_or_else(|| format!("{arg} needs a value"))?;
                    let field = match arg.as_str() {
                        "--name" => &mut options.name,
                        "--harness" => &mut options.harness,
                        "--authentication" => &mut options.authentication,
                        _ => &mut options.launcher,
                    };
                    if field.replace(value.clone()).is_some() {
                        return Err(format!("{arg} was supplied twice").into());
                    }
                }
                "--dangerously-allow-unowned" => options.allow_unowned = true,
                value if value.starts_with('-') => {
                    return Err(
                        format!("unknown launch option: {value}; use agent launch --help").into(),
                    );
                }
                _ => {
                    if options.workspace.replace(arg.into()).is_some() {
                        return Err("launch accepts one workspace".into());
                    }
                }
            }
        }
        if options
            .name
            .as_ref()
            .is_some_and(|name| !host_platform::valid_agent_name(name))
        {
            return Err("invalid agent name".into());
        }
        if options
            .authentication
            .as_deref()
            .is_some_and(|mode| !matches!(mode, "client" | "host-vault"))
        {
            return Err("authentication must be client or host-vault".into());
        }
        Ok(options)
    }
}

fn default_name(workspace: &Path) -> String {
    let stem: String = workspace
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(63)
        .collect();
    let stem = stem.trim_matches('-');
    if stem.is_empty() {
        "workspace".into()
    } else {
        stem.into()
    }
}

fn matches(agent: &host_agents::Agent, workspace: &Path, script: Option<&Path>) -> bool {
    agent
        .folder
        .as_ref()
        .is_some_and(|folder| Path::new(folder) == workspace)
        && script.is_none_or(|script| {
            agent.host_script.as_ref().is_some_and(|path| {
                Path::new(path)
                    .canonicalize()
                    .is_ok_and(|path| path == script)
            })
        })
}

fn select(
    options: &Options,
    workspace: &Path,
    script: Option<&Path>,
) -> Result<(String, Option<host_agents::Agent>), Error> {
    let agents = host_agents::list()?;
    let name = if let Some(name) = &options.name {
        name.clone()
    } else {
        let matching: Vec<_> = agents
            .iter()
            .filter(|agent| matches(agent, workspace, script))
            .collect();
        match matching.as_slice() {
            [agent] => agent.name.clone(),
            [] => default_name(workspace),
            _ => {
                let choices = matching
                    .iter()
                    .map(|agent| agent.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
                    return Err(format!("more than one matching agent ({choices}); repeat agent launch with --name NAME to select a saved binding").into());
                }
                println!("Saved agents for this workspace: {choices}");
                let answer = input("Agent name (Enter to leave unchanged): ")?.unwrap_or_default();
                matching.iter().find(|agent| agent.name == answer)
                    .ok_or_else(|| format!("no saved agent selected; repeat agent launch with --name NAME ({choices})"))?
                    .name.clone()
            }
        }
    };
    let current = agents.iter().find(|agent| agent.name == name);
    if let Some(agent) = current {
        host_agents::by_id(&agents, &agent.id)?;
        // Compare the effective existing launcher. An omitted agent setting
        // can already resolve to the explicitly requested built-in or host
        // default; that case needs no configuration change.
        let launcher_matches = if let Some(requested) = options.launcher.as_deref() {
            let selected = host_lifecycle::selected_launcher(agent)?;
            match selected["kind"].as_str() {
                Some("script") => selected["script"].as_str() == Some(requested),
                Some("manager") => requested
                    .strip_prefix("manager:")
                    .is_some_and(|path| selected["script"].as_str() == Some(path)),
                kind => kind == Some(requested),
            }
        } else {
            true
        };
        if !matches(agent, workspace, script) || !launcher_matches {
            return Err(format!("agent {name} has a different workspace, harness or launcher; its configuration is unchanged. Choose another --name or use its configured workspace").into());
        }
    }
    Ok((name, current.cloned()))
}

pub(crate) fn input(prompt: &str) -> Result<Option<String>, Error> {
    print!("{prompt}");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    Ok((crate::terminal_input::read_line(&mut answer)? != 0).then(|| answer.trim().to_owned()))
}

fn consent(prompt: &str) -> Result<bool, Error> {
    Ok(input(prompt)?
        .is_some_and(|answer| matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes")))
}

fn phase(name: &str, error: impl std::fmt::Display) -> Error {
    let error = crate::network_guard::sanitize_with_limit(&error.to_string(), usize::MAX);
    format!("First-agent {name} failed: {error}. Saved agent state is retained. Repair this phase, then repeat agent launch with the same workspace/name; use agent diagnostics for runtime failures").into()
}

fn current_selection(agent: &host_agents::Agent) -> Result<host_agents::Agent, Error> {
    let current = host_agents::refresh(agent)?;
    if current.folder != agent.folder
        || current.host_script != agent.host_script
        || current.launcher != agent.launcher
    {
        return Err("the selected agent's workspace, harness or launcher changed; its saved configuration and current run are unchanged. Repeat launch with the intended selection".into());
    }
    Ok(current)
}

async fn start(agent: &host_agents::Agent) -> Result<(), Error> {
    let directory = host_platform::config_dir().join("agents").join(&agent.name);
    let lock = tokio::task::spawn_blocking(move || {
        host_lifecycle::SetupLock::acquire_in(&directory, None)
    })
    .await??;
    let current = current_selection(agent)?;
    #[cfg(target_os = "macos")]
    host_boot::warn_broad_shares(&current);
    // An interactive launch never replays saved task arguments. The existing
    // lifecycle still reuses a live command, regardless of this empty override.
    let mut observed =
        host_lifecycle::start(&current, "start", Some(lock), Some(&[]), false).await?;
    if let Some(error) = observed["error"].as_str() {
        return Err(error.into());
    }
    // Lifecycle already checked this launch. Reuse its observation only for
    // this wait; attachment reads and checks the current terminal separately.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while observed["attachable"] != true
        && host_lifecycle::reuses_current_launch(&observed)
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(50)).await;
        observed = host_lifecycle::runtime(&current).await?;
    }
    Ok(())
}

enum CodexLogin {
    Cancelled,
    NormalApprovals,
    Imported,
}

async fn codex_login(
    agent: &host_agents::Agent,
    resume_existing: bool,
) -> Result<CodexLogin, Error> {
    let root = host_platform::config_dir();
    let directory = root.join("agents").join(&agent.name);
    let _lock = tokio::task::spawn_blocking(move || {
        host_lifecycle::SetupLock::acquire_in(&directory, None)
    })
    .await??;
    current_selection(agent)?;
    if host_lifecycle::runtime(agent).await?["runtime_state"] != "stopped" {
        return Ok(CodexLogin::NormalApprovals);
    }
    let home = root.join("agents").join(&agent.name).join("home");
    let auth = home.join(".codex/auth.json");
    let host_auth = std::env::var_os("CODEX_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".codex")
        })
        .join("auth.json");
    let agent_login =
        crate::subscription_login::inspect(&auth, crate::subscription_login::Client::Codex);
    let host_login =
        crate::subscription_login::inspect(&host_auth, crate::subscription_login::Client::Codex);
    println!(
        "Codex authentication for {}: client-held (readable by this guest).",
        agent.name
    );
    for (label, state) in [("Agent login", &agent_login), ("Host login", &host_login)] {
        println!(
            "{label}: {}{}",
            crate::operator_output::text(&state["state"]),
            state["kind"]
                .as_str()
                .map(|kind| format!(
                    " ({kind}; local file inspected, provider validity unverified)"
                ))
                .unwrap_or_default()
        );
        crate::operator_output::field("  Recorded account", &state["account_id"]);
    }
    if resume_existing && agent_login["state"] == "found" {
        println!(
            "Resuming the agent's saved login. No import, reset or new authorization is requested. Use agent auth {} to choose another authentication action.",
            agent.name
        );
        return Ok(CodexLogin::NormalApprovals);
    }
    let agent_present = agent_login["state"] != "missing";
    let agent_subscription =
        agent_login["state"] == "found" && agent_login["kind"] == "subscription";
    let host_subscription =
        !agent_present && host_login["state"] == "found" && host_login["kind"] == "subscription";
    let host_api_key =
        !agent_present && host_login["state"] == "found" && host_login["kind"] == "API key";
    if agent_subscription {
        println!(
            "  a  Authorize the agent's selected subscription for this agent until removed or replaced"
        );
    }
    if host_subscription {
        println!(
            "  h  Copy the found host subscription to this empty agent, then authorize it for this agent until removed or replaced"
        );
    }
    if host_api_key {
        println!(
            "  h  Copy the found host API-key login into this empty agent (readable by guest commands; host original unchanged)"
        );
        println!(
            "The key uses its provider's API billing. Existing network and credential policy still applies; copying grants no additional access."
        );
    }
    if agent_subscription || host_subscription {
        println!(
            "Authorization uses the host encrypted store to recognize only this login and verified renewals at Codex's provider. It does not change explicit network/credential denials. A copied login stays readable by the guest; the host original is unchanged. Storage is selected on first import."
        );
    }
    if agent_present {
        println!(
            "Enter resumes retained agent state; it does not force a new sign-in. Existing approvals still apply."
        );
    } else {
        let prefix = host_lifecycle::current_instance_command()?;
        let name = host_lifecycle::shell_quote(&agent.name);
        println!(
            "Enter starts Codex without preloaded authentication. Use its supported sign-in in the guest. If routing discovery times out after a delayed decision, retain the saved login. A grant for an old run does not authorize a new run.\nRecovery for this selected instance and agent:\n  {prefix} agent stop {name}\n  {prefix} agent auth {name}\n  {prefix} agent launch --name {name}\nIn authentication setup, select client-held state and authorize the found subscription through the existing import. Inspect prior task effects before retrying a task."
        );
    }
    loop {
        let prompt = if agent_present {
            "Codex login [displayed action / Enter: continue / q: cancel]: "
        } else {
            "Codex login [displayed action / file PATH / Enter: continue / q: cancel]: "
        };
        let Some(choice) = input(prompt)? else {
            return Ok(CodexLogin::Cancelled);
        };
        let source = match choice.as_str() {
            "" => return Ok(CodexLogin::NormalApprovals),
            "q" => return Ok(CodexLogin::Cancelled),
            "a" if agent_subscription => auth.clone(),
            "h" if host_subscription || host_api_key => host_auth.clone(),
            _ if !agent_present && choice.starts_with("file ") => {
                PathBuf::from(choice.trim_start_matches("file "))
            }
            _ => {
                println!(
                    "Choose a displayed action, Enter to continue, or q to cancel. Existing login state is retained."
                );
                continue;
            }
        };
        let selected =
            crate::subscription_login::inspect(&source, crate::subscription_login::Client::Codex);
        if selected["state"] != "found" {
            println!(
                "Selected input is {} and is not a supported Codex login. No login was copied or authorized.",
                crate::operator_output::text(&selected["state"])
            );
            continue;
        }
        current_selection(agent)?;
        let result = async {
            let source = source.canonicalize().map_err(|_| "cannot resolve selected Codex login input")?;
            if auth.canonicalize().ok().as_ref() != Some(&source) {
                crate::coord_setup::copy_codex_login(&home, &source)?;
            } else {
                crate::coord_setup::codex_state(&home, None, false, Some("adopt"))?;
            }
            if selected["kind"] == "API key" {
                println!("API-key login copied for {}. The host original and access policy are unchanged.", agent.name);
                return Ok(());
            }
            // Use the existing trusted import operation. Neither copying nor
            // an adoption marker is evidence for an automatic credential grant.
            let status = tokio::process::Command::new(root.join("bin/safeyolo"))
                .arg("--config").arg(host_platform::config_path())
                .args(["credentials", "import-codex", &format!("codex-{}", agent.id), "--agent", &agent.name, "--auth-file"])
                .arg(&auth)
                .kill_on_drop(true)
                .status().await?;
            if !status.success() {
                return Err("selected login was not authorized; repair the agent login or keep normal approvals".into());
            }
            Ok::<(), Error>(())
        }.await;
        match result {
            Ok(()) => return Ok(CodexLogin::Imported),
            Err(error) => {
                return Err(phase(
                    "Codex authorization",
                    format!(
                        "{error}. Any completed copy is retained. Inspect credentials list and agent auth {} --json before another import; no failed authorization is retried automatically",
                        agent.name
                    ),
                ));
            }
        }
    }
}

pub(crate) async fn select_codex_login(agent: &host_agents::Agent) -> Result<(), Error> {
    if matches!(codex_login(agent, false).await?, CodexLogin::Cancelled) {
        println!("Authentication selection cancelled; retained login and approvals are unchanged.");
    }
    Ok(())
}

pub(crate) fn harness_setup(root: &Path, harness: &str) -> Result<(PathBuf, &'static str), Error> {
    let (script, client) = match harness {
        "claude" => ("claude-host-setup.sh", "Claude"),
        "codex" => ("codex-host-setup.sh", "Codex"),
        _ => {
            return Err(format!(
                "no shipped first-launch setup for harness {harness}; available: claude, codex"
            )
            .into());
        }
    };
    let path = root
        .join("assets/contrib")
        .join(script)
        .canonicalize()
        .map_err(|error| phase("shipped harness setup", error))?;
    Ok((path, client))
}

pub(crate) async fn run(args: &[String]) -> Result<i32, Error> {
    if args == ["--help"] {
        println!("{HELP}");
        return Ok(0);
    }
    let options = Options::parse(args)?;
    crate::host_root::refuse_root("launch an agent")?;
    let root = host_platform::config_dir();
    let requested_script = options
        .harness
        .as_deref()
        .map(|harness| harness_setup(&root, harness).map(|(script, _)| script))
        .transpose()?;
    let saved_workspace = if options.workspace.is_none() {
        options
            .name
            .as_deref()
            .map(|name| {
                host_agents::list().map(|agents| {
                    agents
                        .into_iter()
                        .find(|agent| agent.name == name)
                        .and_then(|agent| agent.folder)
                        .map(PathBuf::from)
                })
            })
            .transpose()?
            .flatten()
    } else {
        None
    };
    let workspace = host_boot::workspace(
        options
            .workspace
            .as_deref()
            .or(saved_workspace.as_deref())
            .unwrap_or(Path::new(".")),
        options.allow_unowned,
    )?;
    let (name, existing) = select(&options, &workspace, requested_script.as_deref())?;
    let harness = if let Some(harness) = options.harness.as_deref() {
        harness
    } else if let Some(agent) = &existing {
        let saved = agent
            .host_script
            .as_ref()
            .and_then(|path| Path::new(path).canonicalize().ok());
        ["claude", "codex"].into_iter().find(|harness| {
            harness_setup(&root, harness).is_ok_and(|(script, _)| Some(script) == saved)
        }).ok_or_else(|| format!("agent {name}'s saved harness setup is unavailable or is not a shipped Claude/Codex setup; inspect agent diagnostics {name} and use agent start {name} for its configured command"))?
    } else {
        "claude"
    };
    let (script, client) = harness_setup(&root, harness)?;
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Err("agent launch needs an interactive host terminal for consent, login and approvals; use explicit agent create/start commands for automation".into());
    }
    let displayed_workspace =
        crate::network_guard::sanitize_with_limit(&workspace.to_string_lossy(), usize::MAX);
    println!("SafeYolo host — agent {name}, workspace {displayed_workspace}");
    let create = existing.is_none();
    let mut authentication = options.authentication.clone();
    let command = root
        .join("agents")
        .join(&name)
        .join("home/.safeyolo-command");
    let command_exists = command
        .metadata()
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0);
    let repair = if let Some(agent) = &existing
        && !command_exists
    {
        !host_lifecycle::reuses_current_launch(&host_lifecycle::runtime(agent).await?)
    } else {
        false
    };
    let agent = if let Some(agent) = existing.filter(|_| !repair) {
        println!(
            "Reusing agent {} ({}) and its persistent home.",
            agent.name, agent.id
        );
        agent
    } else {
        if repair {
            println!(
                "The stopped agent's harness command is missing or not executable. Setup will repair it and retain the agent identity and home."
            );
        }
        println!(
            "Setup runs the shipped {harness} host script as your host account. The script writes this agent's persistent home, SafeYolo context and MCP settings. The guest can read and write {displayed_workspace} at /workspace. {client} may run tools without per-tool prompts inside this sandbox; SafeYolo network and credential policy still applies.",
        );
        if !consent("Run this setup and share this workspace? [y/N] ")? {
            println!("Setup declined; saved agents and services are unchanged.");
            return Ok(0);
        }
        if authentication.is_none() {
            println!(
                "Client-held: sign in with the native client inside the sandbox; no host client installation is needed. Host-vault: select an existing vault entry or a supported file-backed subscription login acquired through your trusted workflow. SafeYolo does not acquire a new host login or read a keychain. If you have no host login file, choose client-held sign-in."
            );
            println!(
                "Choose credential custody for {client}. Client-held authentication is readable by the guest. Host-vault authentication keeps the selected {harness} subscription login in the host encrypted store and sends only scoped service tokens to the guest. The first import selects storage; passphrase storage requires explicit unlock. Host renewal can rotate refresh tokens and make another client using the original login require sign-in again. Import grants no service, network, credential or risky-route approval."
            );
            let choice =
                input("Authentication [host-vault/client, Enter: client]: ")?.unwrap_or_default();
            authentication = Some(
                match choice.as_str() {
                    "" | "client" => "client",
                    "host-vault" => "host-vault",
                    _ => {
                        return Err(
                            "select host-vault or client; saved setup was not changed".into()
                        );
                    }
                }
                .into(),
            );
        }
        let copy = if authentication.as_deref() == Some("host-vault") {
            Some(false)
        } else if harness == "claude" {
            let host_home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
            let login = crate::subscription_login::inspect(
                &host_home.join(".claude/.credentials.json"),
                crate::subscription_login::Client::Claude,
            );
            println!(
                "Host Claude login: {} (local file inspection; provider validity unverified).",
                crate::operator_output::text(&login["state"])
            );
            if login["state"] == "found"
                || host_home.join(".claude.json").is_file()
                || host_home.join(".claude/settings.json").is_file()
            {
                println!(
                    "Optional copy: selected identity/settings, plugins, commands, agents and skills into this agent home. {} Guest commands can read copied inputs. Sessions and history are excluded. The host originals stay unchanged.",
                    if login["state"] == "found" {
                        "A supported subscription login is included."
                    } else {
                        "No supported subscription login was found; copying settings does not establish authentication."
                    }
                );
                Some(consent("Copy these available host inputs? [y/N] ")?)
            } else {
                println!(
                    "No supported host login or settings found. Sign in with Claude inside the agent; no host inputs will be copied."
                );
                Some(false)
            }
        } else {
            println!(
                "Codex uses authentication and settings in this agent's ~/.codex. Setup preserves that state; a host login choice follows."
            );
            None
        };
        let mut settings = vec![
            ("folder".into(), workspace.to_string_lossy().into_owned()),
            ("host_script".into(), script.to_string_lossy().into_owned()),
        ];
        if let Some(launcher) = &options.launcher {
            settings.push(("launcher".into(), launcher.clone()));
        }
        if options.allow_unowned {
            settings.push(("dangerously_allow_unowned".into(), "true".into()));
        }
        println!("Preparing the shipped harness setup…");
        host_agents::configure_with_host_state(&name, &settings, create, None, copy)
            .await
            .map_err(|error| phase("host setup", error))?
    };
    let saved_gateway = crate::coding_client::selected(
        &root.join("agents").join(&agent.name).join("home"),
        harness,
    )?;
    let host_vault = authentication.as_deref() == Some("host-vault")
        || authentication.is_none() && saved_gateway;
    if authentication.as_deref() == Some("client") && saved_gateway {
        crate::host_client_auth::guide(&agent, "client").await?;
    }
    let login = if harness == "codex" && !host_vault {
        codex_login(&agent, !create)
            .await
            .map_err(|error| phase("Codex login selection", error))?
    } else {
        CodexLogin::NormalApprovals
    };
    if matches!(login, CodexLogin::Cancelled) {
        println!(
            "Launch cancelled; saved agent state is retained. Services and the coding client were not started by this launch."
        );
        return Ok(0);
    }
    println!("Starting or reusing the installed services…");
    let started = host_commands::start_proxy()
        .await
        .map_err(|error| phase("services", error))?;
    crate::native_client::admin(
        &host_platform::config_path(),
        "/admin/instance",
        Method::GET,
        Value::Null,
        Duration::from_secs(5),
    )
    .await
    .map_err(|error| phase("proxy readiness", error))?;
    if crate::coord_rooms::status(&root)
        .await
        .map_err(|error| phase("Coord readiness", error))?["state"]
        != "running"
    {
        return Err(phase(
            "Coord readiness",
            "managed NATS is not healthy; inspect coord status and the owned NATS log",
        ));
    }
    if host_vault {
        crate::host_client_auth::guide(&agent, "host-vault")
            .await
            .map_err(|error| phase("host-vault authentication", error))?;
        crate::host_client_auth::ready(&agent).await?;
    } else {
        println!(
            "Authentication: client-held. Use agent auth {} to inspect or choose host-vault authentication for this agent.",
            agent.name
        );
    }
    // An offline import cannot unlock a future process. After readiness, ask
    // explicitly for that process's unlock before starting the selected client.
    // Imports into a reused proxy already unlock through the credential command.
    if matches!(login, CodexLogin::Imported)
        && started.is_some()
        && crate::credentials::storage(
            &crate::native_config::read(&host_platform::config_path())?.data_dir(),
        )? == Some(crate::credentials::Storage::Passphrase)
    {
        println!("Unlock credential storage for the imported Codex login before client startup.");
        let status = tokio::process::Command::new(root.join("bin/safeyolo"))
            .arg("--config")
            .arg(host_platform::config_path())
            .args(["credentials", "unlock"])
            .kill_on_drop(true)
            .status()
            .await?;
        if !status.success() {
            return Err(phase(
                "credential unlock",
                "proxy remains ready; run credentials unlock before retrying launch",
            ));
        }
    }
    println!(
        "Starting or resuming {harness}. First use may download tools; sign in if {client} asks. With default tmux bindings, Ctrl-b then d returns to trusted SafeYolo approvals in this terminal. If you launched from an existing tmux session, press Ctrl-b twice then d instead."
    );
    start(&agent)
        .await
        .map_err(|error| phase("sandbox/harness startup", error))?;
    let mut attach = true;
    loop {
        current_selection(&agent)?;
        if attach {
            let result = host_lifecycle::attach(&agent).await;
            // Guest output stays inside the attached terminal. Host prompts
            // resume only after the operator returns through the host launcher.
            print!("\x1b[0m\x1b[2J\x1b[H");
            match result {
                Err(error) => eprintln!("{}", phase("terminal attachment", error)),
                Ok(code) if code != 0 => eprintln!(
                    "{}",
                    phase(
                        "terminal attachment",
                        format!("launcher returned exit status {code}")
                    )
                ),
                _ => {}
            }
            let observed = host_lifecycle::runtime(&agent).await?;
            if matches!(
                observed["agent_state"].as_str(),
                Some("failed" | "exited" | "stopped")
            ) {
                println!(
                    "Harness session: {}. Sandbox: {}. Exit status: {}.",
                    observed["agent_state"], observed["runtime_state"], observed["exit_code"]
                );
                if let Some(error) = observed["error"].as_str() {
                    eprintln!("{}", phase("harness session", error));
                }
                println!(
                    "If installation or login failed, inspect pending requests before retrying. The retry opens an interactive session; check any previous task's effects before giving it again."
                );
            }
        }
        println!(
            "SafeYolo host controls — {} ({})\nEnter: return to agent | a: inspect pending requests | h: authentication | r: retry a stopped harness | q: keep current state and exit",
            agent.name, agent.id
        );
        match input("SafeYolo host> ")?.as_deref() {
            None | Some("q" | "quit") => return Ok(0),
            Some("") => attach = true,
            Some("a") => {
                if let Err(error) =
                    crate::operator_commands::review_pending(&root, &agent.name).await
                {
                    eprintln!("{}", phase("approvals", error));
                }
                attach = false;
            }
            Some("r") => {
                println!(
                    "This opens an interactive session only. Check any previous task's effects before giving it again."
                );
                let result = async {
                    crate::host_client_auth::ready(&agent).await?;
                    start(&agent).await
                }
                .await;
                match result {
                    Ok(()) => attach = true,
                    Err(error) => {
                        eprintln!("{}", phase("sandbox/harness retry", error));
                        attach = false;
                    }
                }
            }
            Some("h") => {
                if let Err(error) =
                    crate::host_client_auth::run(std::slice::from_ref(&agent.name)).await
                {
                    eprintln!("{}", phase("authentication", error));
                }
                attach = false;
            }
            _ => {
                println!("Choose Enter, a, h, r or q.");
                attach = false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn launch_wait_reuses_start_observation_and_refreshes_pending_commands() {
        use serde_json::json;
        use std::{fs, process::Command};

        const TEST: &str = "host_launch::tests::launch_wait_reuses_start_observation_and_refreshes_pending_commands";
        let Some(root) = std::env::var_os("SAFEYOLO_TEST_LAUNCH_OBSERVATION_ROOT") else {
            for mode in ["ready", "delayed", "error"] {
                let temp = tempfile::tempdir().unwrap();
                let output = Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", TEST, "--nocapture"])
                    .env("SAFEYOLO_TEST_LAUNCH_OBSERVATION_ROOT", temp.path())
                    .env("SAFEYOLO_TEST_LAUNCH_OBSERVATION_MODE", mode)
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "{mode}: {} {}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            return;
        };
        let root = PathBuf::from(root);
        let mode = std::env::var("SAFEYOLO_TEST_LAUNCH_OBSERVATION_MODE").unwrap();
        fs::create_dir(root.join("bin")).unwrap();
        let mut backend = host_platform::guest_command_test_run::OwnedRun::start(&root);
        // Environment changes are confined to this fixture subprocess. The
        // shared helper retains the real namespace and process-birth checks.
        unsafe {
            std::env::set_var(
                "PATH",
                format!("{}:/usr/bin:/bin", root.join("bin").display()),
            );
        }
        host_platform::in_instance(root.clone(), async {
            let workspace = root.join("workspace");
            fs::create_dir(&workspace).unwrap();
            let launcher = root.join("launcher.sh");
            let pid = std::process::id();
            let token = host_lifecycle::process_token(i64::from(pid)).unwrap();
            fs::write(&launcher, format!(r#"#!/bin/sh
case "$1" in
  launch)
    record="$SAFEYOLO_CONFIG_DIR/agents/alice/current-launch.json"
    sed 's/"state":"starting"/"state":"launching", "pid": {pid}, "process_token": "{token}", "runner_pid": {pid}, "runner_token": "{token}"/' "$record" > "$record.tmp" || exit
    mv "$record.tmp" "$record" || exit
    printf launch >> "$SAFEYOLO_CONFIG_DIR/launches";;
  *) exit 0;;
esac
"#)).unwrap();
            fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700)).unwrap();
            host_platform::guest_command_test_run::install_runtime(&root, &format!(r#"#!/bin/bash
printf '%s\n' "$3" >> '{root}/calls'
case "$3" in
  state) printf '{{"id":"%s","status":"running"}}\n' "$4";;
  exec)
    case "${{@: -1}}" in
      *'observe check')
        if [ ! -e '{root}/launches' ]; then printf stopped
        elif [ '{mode}' = error ]; then exit 2
        elif [ '{mode}' = delayed ] && [ ! -e '{root}/checked' ]; then
          touch '{root}/checked'; printf stopped
        else printf running
        fi;;
      *) exit 2;;
    esac;;
  *) exit 2;;
esac
"#, root = root.display()));
            let agent = host_agents::configure("alice", &[
                ("folder".into(), workspace.to_string_lossy().into()),
                ("user_default_args".into(), r#"["saved-task-argument"]"#.into()),
                ("launcher".into(), launcher.to_string_lossy().into()),
            ], true, None).await.unwrap();
            fs::create_dir_all(root.join("data")).unwrap();
            fs::write(root.join("data/instance_id"), "fixture").unwrap();
            let runtime = fs::read(root.join("agents/alice/runtime.json")).unwrap();
            let result = start(&agent).await;
            if mode == "error" {
                assert!(result.unwrap_err().to_string().contains("coding-agent observation failed"));
            } else {
                result.unwrap();
            }
            let calls = fs::read_to_string(root.join("calls")).unwrap();
            let observations = if mode == "delayed" { 3 } else { 2 };
            let record_path = root.join("agents/alice/current-launch.json");
            let mut record: Value = serde_json::from_slice(&fs::read(&record_path).unwrap()).unwrap();
            assert_eq!(calls.lines().filter(|call| *call == "state").count(), observations * 2, "{record}");
            assert_eq!(calls.lines().filter(|call| *call == "exec").count(), observations, "{record}");
            assert_eq!(record["agent_id"], agent.id);
            assert!(!record["command"].as_str().unwrap().contains("saved-task-argument"));
            assert_eq!(record["state"], if mode == "error" { "launching" } else { "running" });
            if mode != "error" {
                // Warm reentry reuses this launch and its single observation.
                fs::write(root.join("calls"), "").unwrap();
                start(&agent).await.unwrap();
                assert_eq!(fs::read_to_string(root.join("calls")).unwrap(), "state\nstate\nexec\n");
                assert_eq!(serde_json::from_slice::<Value>(&fs::read(&record_path).unwrap()).unwrap(), record);
                assert_eq!(fs::read_to_string(root.join("launches")).unwrap(), "launch");
                assert_eq!(fs::read(root.join("agents/alice/runtime.json")).unwrap(), runtime);
                // A prior ready observation grants no authority to attachment.
                record["agent_id"] = json!("ag-replacement");
                fs::write(&record_path, record.to_string()).unwrap();
                assert!(host_lifecycle::attach(&agent).await.unwrap_err().to_string().contains("another agent"));
            }
        }).await;
        backend.child.kill().unwrap();
        backend.assert_exited();
    }

    #[test]
    fn first_use_default_names_use_readable_basenames_and_leave_collision_selection_explicit() {
        let a = default_name(Path::new("/a/a project"));
        assert_eq!(a, "a-project");
        assert!(host_platform::valid_agent_name(&a));
        assert_eq!(a, default_name(Path::new("/b/a project")));
        assert!(host_platform::valid_agent_name(&default_name(Path::new(
            "/"
        ))));
        for folder in ["/a/My_Project", "/a/.project", "/a/---", "/a/项目"] {
            assert!(host_platform::valid_agent_name(&default_name(Path::new(
                folder
            ))));
        }
    }

    #[tokio::test]
    async fn selection_preserves_named_agents_and_refuses_ambiguous_or_conflicting_reuse() {
        let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        host_platform::in_instance(temp.path().to_owned(), async {
            let script = temp.path().join("claude-host-setup.sh");
            std::fs::write(&script, "#!/bin/sh\nexit 99\n").unwrap();
            let folder = temp.path().join("workspace");
            std::fs::create_dir(&folder).unwrap();
            let original = host_agents::configure(
                "chosen",
                &[("folder".into(), folder.to_string_lossy().into())],
                true,
                None,
            )
            .await
            .unwrap();
            let policy = temp.path().join("policy.toml");
            let mut document = std::fs::read_to_string(&policy)
                .unwrap()
                .parse::<toml_edit::DocumentMut>()
                .unwrap();
            document["agents"]["chosen"]["host_script"] =
                toml_edit::value(script.to_string_lossy().as_ref());
            std::fs::write(&policy, document.to_string()).unwrap();
            let saved = std::fs::read(&policy).unwrap();
            let (_, selected) = select(&Options::default(), &folder, Some(&script)).unwrap();
            let selected = selected.unwrap();
            assert_eq!(selected.id, original.id);
            let explicit = Options {
                name: Some("chosen".into()),
                ..Default::default()
            };
            let effective_default = Options {
                name: Some("chosen".into()),
                launcher: Some("tmux-window".into()),
                ..Default::default()
            };
            assert_eq!(
                select(&effective_default, &folder, Some(&script))
                    .unwrap()
                    .1
                    .unwrap()
                    .id,
                original.id
            );
            let different = Options {
                launcher: Some("tmux-pane".into()),
                ..effective_default
            };
            assert!(select(&different, &folder, Some(&script)).is_err());
            assert!(select(&explicit, temp.path(), Some(&script)).is_err());
            assert_eq!(std::fs::read(&policy).unwrap(), saved);
            document["agents"]["chosen"]["folder"] =
                toml_edit::value(temp.path().to_string_lossy().as_ref());
            std::fs::write(&policy, document.to_string()).unwrap();
            let reconfigured = std::fs::read(&policy).unwrap();
            assert!(current_selection(&selected).is_err());
            assert_eq!(std::fs::read(&policy).unwrap(), reconfigured);
            document["agents"]["chosen"]["folder"] =
                toml_edit::value(folder.to_string_lossy().as_ref());
            document["agents"]["other"] = document["agents"]["chosen"].clone();
            document["agents"]["other"]["agent_id"] = toml_edit::value("ag-other");
            std::fs::write(&policy, document.to_string()).unwrap();
            assert!(select(&Options::default(), &folder, Some(&script)).is_err());
            assert_eq!(
                select(&explicit, &folder, Some(&script))
                    .unwrap()
                    .1
                    .unwrap()
                    .id,
                original.id
            );
        })
        .await;
    }

    #[test]
    fn launcher_options_do_not_accept_workspace_setup_or_task_arguments() {
        for args in [
            vec!["--host-script", "./setup.sh"],
            vec!["a", "b"],
            vec!["--", "task"],
            vec!["--name", "a", "--name", "b"],
        ] {
            assert!(
                Options::parse(&args.into_iter().map(str::to_owned).collect::<Vec<_>>()).is_err()
            );
        }
    }
}
