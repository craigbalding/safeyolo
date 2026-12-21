//! First use composes the installed host, agent and operator operations.

use std::{
    io::IsTerminal,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

use crate::{Error, host_agents, host_boot, host_commands, host_lifecycle, host_platform};

#[derive(Default)]
struct Options {
    workspace: Option<PathBuf>,
    name: Option<String>,
    harness: Option<String>,
    authentication: Option<String>,
    launcher: Option<String>,
    allow_unowned: bool,
    keep_running: bool,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self, Error> {
        let mut options = Self::default();
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--name" | "--harness" | "--launcher" | "--authentication" | "--auth" => {
                    let value = args.next().ok_or_else(|| format!("{arg} needs a value"))?;
                    let field = match arg.as_str() {
                        "--name" => &mut options.name,
                        "--harness" => &mut options.harness,
                        "--authentication" | "--auth" => &mut options.authentication,
                        _ => &mut options.launcher,
                    };
                    if field.replace(value.clone()).is_some() {
                        return Err(format!("{arg} was supplied twice").into());
                    }
                }
                "--dangerously-allow-unowned" => options.allow_unowned = true,
                "--keep-running" => options.keep_running = true,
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
            return Err(crate::cli_spec::UsageError(crate::cli_spec::template(
                "agent",
                "invalid_name",
                &[("name", options.name.as_deref().unwrap_or_default())],
            ))
            .into());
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

/// Scripted project launch uses the same saved-agent option checks as the
/// ordinary terminal path. Explicit runtime selections cannot be ignored.
pub(crate) fn project_agent(
    args: &[String],
    name: &str,
) -> Result<(host_agents::Agent, bool), Error> {
    let options = Options::parse(args)?;
    let inventory = host_agents::list()?;
    let agent = inventory
        .iter()
        .find(|agent| agent.name == name)
        .ok_or("selected project agent is unavailable")?;
    let workspace = host_boot::workspace(
        Path::new(
            agent
                .folder
                .as_deref()
                .ok_or("selected project agent has no workspace")?,
        ),
        options.allow_unowned || agent.dangerously_allow_unowned,
    )?;
    let script = options
        .harness
        .as_deref()
        .map(|harness| {
            harness_setup(&host_platform::config_dir(), harness).map(|(script, _)| script)
        })
        .transpose()?;
    let (_, selected) = select(&options, &workspace, script.as_deref())?;
    let agent = selected.ok_or("project launch requires the selected existing agent")?;
    if let Some(requested) = &options.authentication
        && agent.authentication.as_ref() != Some(requested)
    {
        return Err("requested authentication differs from the saved project agent; select it through agent auth in this same instance before starting".into());
    }
    Ok((agent, options.allow_unowned))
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
                for (index, agent) in matching.iter().enumerate() {
                    println!(
                        "  {}  {}  {}",
                        index + 1,
                        agent.name,
                        crate::host_client_auth::client(agent).unwrap_or("custom")
                    );
                }
                let keys = (1..=matching.len())
                    .map(|index| index.to_string())
                    .collect::<Vec<_>>();
                let prompt = crate::cli_spec::template(
                    "launch",
                    "agent_prompt",
                    &[("choices", &keys.join("/"))],
                );
                let Some(answer) = crate::terminal_input::choice(
                    &prompt,
                    &keys.iter().map(String::as_str).collect::<Vec<_>>(),
                    None,
                    &crate::cli_spec::template("launch", "agent_invalid", &[]),
                )?
                else {
                    return Err(crate::terminal_input::Cancelled.into());
                };
                matching[answer.parse::<usize>()? - 1].name.clone()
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
        if agent
            .folder
            .as_deref()
            .is_some_and(|folder| Path::new(folder) != workspace)
        {
            return Err(crate::cli_spec::template(
                "agent",
                "collision",
                &[
                    ("name", &name),
                    (
                        "existing_workspace",
                        &crate::operator_output::path(Path::new(agent.folder.as_deref().unwrap())),
                    ),
                    ("workspace", &crate::operator_output::path(workspace)),
                    ("command", &host_lifecycle::current_instance_command()?),
                    ("alternative_name", &format!("{name}-review")),
                ],
            )
            .into());
        }
        if !matches(agent, workspace, script) || !launcher_matches {
            return Err(format!("agent {name} has a different workspace, harness or launcher; its configuration is unchanged. Choose another --name or use its configured workspace").into());
        }
    }
    Ok((name, current.cloned()))
}

pub(crate) fn input(prompt: &str) -> Result<Option<String>, Error> {
    Ok(crate::terminal_input::prompt(prompt)?)
}

fn consent(prompt: &str) -> Result<bool, Error> {
    Ok(
        crate::terminal_input::choice(prompt, &["y", "n"], Some("n"), "Enter y or n.")?.as_deref()
            == Some("y"),
    )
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
    if resume_existing && agent_login["state"] == "found" {
        return Ok(CodexLogin::NormalApprovals);
    }
    let agent_present = agent_login["state"] != "missing";
    let agent_subscription =
        agent_login["state"] == "found" && agent_login["kind"] == "subscription";
    let authorized =
        agent_subscription && crate::host_client_auth::codex_adoption_recorded(agent).await;
    let host_subscription =
        !agent_present && host_login["state"] == "found" && host_login["kind"] == "subscription";
    let host_api_key =
        !agent_present && host_login["state"] == "found" && host_login["kind"] == "API key";
    if !agent_present && host_login["state"] != "found" {
        println!(
            "{}",
            crate::cli_spec::template("launch", "codex_missing", &[])
        );
        loop {
            match input(&crate::cli_spec::template("launch", "codex_sign_in", &[]))?.as_deref() {
                Some("") => return Ok(CodexLogin::NormalApprovals),
                None | Some("q" | "Q") => return Ok(CodexLogin::Cancelled),
                _ => eprintln!("Press Enter to sign in, or q to cancel."),
            }
        }
    }
    println!(
        "{}",
        crate::cli_spec::template(
            "launch",
            if agent_present {
                if authorized {
                    "codex_retained"
                } else {
                    "codex_retained_unapproved"
                }
            } else {
                "codex_host"
            },
            &[(
                "account",
                (if agent_present {
                    &agent_login
                } else {
                    &host_login
                })["account_id"]
                    .as_str()
                    .unwrap_or("account identity unavailable")
            )]
        )
    );
    loop {
        let Some(choice) = crate::cli_spec::choose("launch", "codex", &[], None)? else {
            return Ok(CodexLogin::Cancelled);
        };
        let source = match choice.as_str() {
            "2" => return Ok(CodexLogin::NormalApprovals),
            "1" if agent_subscription => auth.clone(),
            "1" if host_subscription || host_api_key => host_auth.clone(),
            "1" => return Ok(CodexLogin::NormalApprovals),
            _ => unreachable!(),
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
            if crate::host_client_auth::codex_adoption_recorded(agent).await { return Ok(()); }
            println!("{}", crate::cli_spec::template("launch", "codex_adoption", &[("name", &agent.name)]));
            match crate::cli_spec::choose("launch", "codex_adopt", &[], None)?.as_deref() {
                Some("y") => {},
                Some("n") => return Ok(()),
                _ => return Err(crate::terminal_input::Cancelled.into()),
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
            Err(error)
                if error
                    .downcast_ref::<crate::terminal_input::Cancelled>()
                    .is_some() =>
            {
                return Ok(CodexLogin::Cancelled);
            }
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
    let home = host_platform::config_dir()
        .join("agents")
        .join(&agent.name)
        .join("home");
    let login = crate::subscription_login::inspect(
        &home.join(".codex/auth.json"),
        crate::subscription_login::Client::Codex,
    );
    if login["state"] == "missing" {
        let runtime = host_lifecycle::runtime(agent).await?;
        println!(
            "{}",
            crate::cli_spec::template(
                "launch",
                "codex_review_missing",
                &[
                    ("name", &agent.name),
                    (
                        "state",
                        &crate::operator_output::text(&runtime["runtime_state"])
                    )
                ]
            )
        );
        if crate::cli_spec::choose("launch", "codex_file", &[], None)?.as_deref() != Some("i") {
            return Ok(());
        }
        if runtime["runtime_state"] != "stopped" {
            return Err(format!("Stop {} before changing authentication.", agent.name).into());
        }
        let Some(file) = input(&crate::cli_spec::template(
            "launch",
            "codex_file_prompt",
            &[],
        ))?
        else {
            return Ok(());
        };
        if file.eq_ignore_ascii_case("q") {
            return Ok(());
        }
        let source = PathBuf::from(file);
        let observed =
            crate::subscription_login::inspect(&source, crate::subscription_login::Client::Codex);
        if observed["state"] != "found" {
            return Err(crate::cli_spec::template(
                "credentials",
                if observed["state"] == "unreadable" {
                    "unreadable_file"
                } else {
                    "unsupported_file"
                },
                &[("client", "Codex")],
            )
            .into());
        }
        println!(
            "{}",
            crate::cli_spec::template(
                "launch",
                "codex_file_found",
                &[(
                    "account",
                    observed["account_id"]
                        .as_str()
                        .unwrap_or("account identity unavailable")
                )]
            )
        );
        if crate::cli_spec::choose("launch", "codex_copy", &[("name", &agent.name)], None)?
            .as_deref()
            != Some("y")
        {
            return Ok(());
        }
        let directory = host_platform::config_dir().join("agents").join(&agent.name);
        let _lock = tokio::task::spawn_blocking(move || {
            host_lifecycle::SetupLock::acquire_in(&directory, None)
        })
        .await??;
        current_selection(agent)?;
        if host_lifecycle::runtime(agent).await?["runtime_state"] != "stopped" {
            return Err(format!("Stop {} before changing authentication.", agent.name).into());
        }
        let command = host_lifecycle::current_instance_command()?;
        if home.join(".codex/auth.json").try_exists()? {
            return Err(crate::cli_spec::template(
                "launch",
                "codex_copy_conflict",
                &[("name", &agent.name), ("command", &command)],
            )
            .into());
        }
        crate::coord_setup::copy_codex_login(&home, &source).map_err(|error| -> Error {
            format!(
                "{}\n{}",
                crate::cli_spec::template(
                    "launch",
                    "codex_copy_failed",
                    &[("name", &agent.name), ("command", &command)]
                ),
                crate::network_guard::sanitize_with_limit(&error.to_string(), usize::MAX)
            )
            .into()
        })?;
        println!(
            "{}",
            crate::cli_spec::template(
                "launch",
                "codex_copied",
                &[("name", &agent.name), ("command", &command)]
            )
        );
        return Ok(());
    }
    if matches!(codex_login(agent, false).await?, CodexLogin::Cancelled) {
        println!("Authentication selection cancelled; retained login and approvals are unchanged.");
    }
    Ok(())
}

pub(crate) fn harness_setup(root: &Path, harness: &str) -> Result<(PathBuf, &'static str), Error> {
    crate::host_harness::setup(root, harness)
}

pub(crate) async fn run(args: &[String]) -> Result<i32, Error> {
    let result = run_inner(args).await;
    if result.as_ref().is_err_and(|error| {
        error
            .downcast_ref::<crate::terminal_input::Cancelled>()
            .is_some()
    }) {
        eprintln!(
            "{}",
            crate::cli_spec::template("launch", "cancelled_new", &[])
        );
        return Ok(0);
    }
    if result.as_ref().is_err_and(|error| {
        error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::Interrupted)
    }) {
        // Recovery output must not replace the original interrupt if a second
        // read fails or the workspace has disappeared during cancellation.
        let saved = (|| -> Result<_, Error> {
            let options = Options::parse(args)?;
            let workspace = options
                .workspace
                .clone()
                .unwrap_or(std::env::current_dir()?)
                .canonicalize()?;
            Ok(host_agents::list()?.into_iter().find(|agent| {
                options.name.as_deref().map_or_else(
                    || {
                        agent
                            .folder
                            .as_deref()
                            .is_some_and(|folder| Path::new(folder) == workspace)
                    },
                    |name| agent.name == name,
                )
            }))
        })();
        if let Ok(Some(agent)) = saved {
            if host_lifecycle::runtime(&agent)
                .await
                .is_ok_and(|observed| observed["runtime_state"] == "stopped")
                && let Ok(command) = host_lifecycle::current_instance_command()
            {
                eprintln!(
                    "{}",
                    crate::cli_spec::template(
                        "launch",
                        "incomplete",
                        &[("name", &agent.name), ("command", &command)]
                    )
                );
            }
        } else if matches!(saved, Ok(None)) {
            eprintln!(
                "{}",
                crate::cli_spec::template("launch", "cancelled_new", &[])
            );
        }
    }
    result
}

async fn run_inner(args: &[String]) -> Result<i32, Error> {
    use crate::{cli_spec, host_client_auth};
    if args == ["--help"] {
        print!(
            "{}",
            crate::cli_spec::find(&["agent", "launch"])
                .expect("compiled command")
                .help()
        );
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
    let terminal = std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
        && !crate::operator_output::json_requested();
    let harness = if let Some(harness) = options.harness.as_deref() {
        crate::host_harness::named(harness)
    } else if let Some(agent) = &existing {
        agent
            .host_script
            .as_deref()
            .and_then(|path| crate::host_harness::installed(&root, Path::new(path)))
    } else {
        if !terminal {
            return Err(cli_spec::UsageError(cli_spec::template(
                "launch",
                "harness_nonterminal",
                &[],
            ))
            .into());
        }
        println!("{}", cli_spec::template("launch", "harness", &[]));
        match cli_spec::choose("launch", "harness", &[], None)?.as_deref() {
            Some("1") => crate::host_harness::named("claude"),
            Some("2") => crate::host_harness::named("codex"),
            Some("3") => crate::host_harness::named("pi"),
            _ => {
                println!("{}", cli_spec::template("launch", "cancelled_new", &[]));
                return Ok(0);
            }
        }
    };
    let script = if let Some(harness) = harness {
        harness_setup(&root, harness.name)?.0
    } else {
        PathBuf::from(
            existing
                .as_ref()
                .and_then(|agent| agent.host_script.as_deref())
                .ok_or(
                    "saved agent has no harness setup; configure its --host-script before launch",
                )?,
        )
    };
    let client = harness.map_or("configured command", |h| h.label);
    let gateway_supported = harness.is_some_and(|h| h.authentication.contains(&"host-vault"));
    let harness = harness.map_or("custom", |h| h.name);
    if options.authentication.as_deref() == Some("host-vault") && !gateway_supported {
        return Err(format!("{client} launch uses its saved client configuration. Automatic host-vault setup is unavailable for this harness; select --authentication client and configure its provider in the client").into());
    }
    let saved_gateway = existing
        .as_ref()
        .filter(|_| gateway_supported)
        .map(|agent| {
            crate::coding_client::selected(
                &root.join("agents").join(&agent.name).join("home"),
                harness,
            )
        })
        .transpose()?
        .unwrap_or(false);
    let saved_command = root
        .join("agents")
        .join(&name)
        .join("home/.safeyolo-command");
    let repair = existing.as_ref().is_some_and(|_| {
        !saved_command
            .metadata()
            .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
    });
    let create = existing.is_none();
    let mut authentication = options.authentication.clone().or_else(|| {
        existing
            .as_ref()
            .and_then(|agent| agent.authentication.clone())
            .or_else(|| {
                existing.as_ref().map(|_| {
                    if saved_gateway {
                        "host-vault"
                    } else {
                        "client"
                    }
                    .into()
                })
            })
    });
    if authentication.is_none() && !gateway_supported {
        authentication = Some("client".into());
    }
    if !terminal && (create || repair || authentication.is_none()) {
        return Err(cli_spec::UsageError("Agent setup needs a terminal for workspace consent. Use complete agent create/start commands for automation.".into()).into());
    }
    let command = host_lifecycle::current_instance_command()?;
    // Installation remains noninteractive. A fresh public launch makes the
    // instance-wide policy choice before agent setup or ordinary traffic.
    let first_policy = create && crate::policy_setup::fresh(&host_platform::config_path())?;
    if first_policy && !crate::policy_setup::command(&host_platform::config_path(), &[]).await? {
        return Ok(0);
    }
    let saved_host_binding = existing
        .as_ref()
        .filter(|_| gateway_supported)
        .map(|agent| host_client_auth::saved_host_binding(agent, harness))
        .transpose()?
        .unwrap_or(false);
    let mut host_selection = None;
    if authentication.is_none() {
        if crate::credential_source::select(&host_platform::config_path(), false)
            .await?
            .is_none()
        {
            return Ok(0);
        }
        loop {
            println!(
                "{}",
                cli_spec::template(
                    "launch",
                    "authentication",
                    &[(
                        "client",
                        if harness == "claude" {
                            "Claude"
                        } else {
                            "Codex"
                        }
                    )]
                )
            );
            match cli_spec::choose("launch", "authentication", &[], None)?.as_deref() {
                Some("1") => match host_client_auth::select_host(harness).await? {
                    host_client_auth::HostSelection::Selected(selection) => {
                        host_selection = Some(host_client_auth::HostSelection::Selected(selection));
                        authentication = Some("host-vault".into());
                        break;
                    }
                    host_client_auth::HostSelection::Back => continue,
                    host_client_auth::HostSelection::Cancelled => return Ok(0),
                },
                Some("2") => {
                    authentication = Some("client".into());
                    break;
                }
                _ => {
                    println!("{}", cli_spec::template("launch", "cancelled_new", &[]));
                    return Ok(0);
                }
            }
        }
    } else if authentication.as_deref() == Some("host-vault")
        && (!saved_gateway || !saved_host_binding)
    {
        if crate::credential_source::select(&host_platform::config_path(), false)
            .await?
            .is_none()
        {
            return Ok(0);
        }
        host_selection = Some(host_client_auth::select_host(harness).await?);
        if !matches!(
            host_selection,
            Some(host_client_auth::HostSelection::Selected(_))
        ) {
            return Ok(0);
        }
    }
    let agent = if let Some(agent) = existing.filter(|_| !repair) {
        agent
    } else {
        println!(
            "{}",
            cli_spec::template(
                "launch",
                "consent",
                &[
                    ("name", &name),
                    ("harness", client),
                    ("workspace", &crate::operator_output::path(&workspace))
                ]
            )
        );
        if !consent(&cli_spec::template("launch", "consent_prompt", &[]))? {
            println!(
                "{}",
                cli_spec::template(
                    "launch",
                    if create {
                        "cancelled_new"
                    } else {
                        "cancelled_saved"
                    },
                    &[("command", &command), ("name", &name)]
                )
            );
            return Ok(0);
        }
        let mut settings = vec![
            (
                "authentication".into(),
                authentication
                    .clone()
                    .ok_or("authentication selection missing")?,
            ),
            ("folder".into(), workspace.to_string_lossy().into_owned()),
            ("host_script".into(), script.to_string_lossy().into_owned()),
        ];
        if let Some(launcher) = &options.launcher {
            settings.push(("launcher".into(), launcher.clone()));
        }
        if options.allow_unowned {
            settings.push(("dangerously_allow_unowned".into(), "true".into()));
        }
        host_agents::configure_with_host_state(&name, &settings, create, None, Some(false))
            .await
            .map_err(|error| phase("host setup", error))?
    };
    let host_vault = authentication.as_deref() == Some("host-vault");
    if !host_vault && saved_gateway {
        host_client_auth::guide(&agent, "client").await?;
    }
    if harness == "codex"
        && !host_vault
        && matches!(codex_login(&agent, !create).await?, CodexLogin::Cancelled)
    {
        println!(
            "{}",
            cli_spec::template(
                "launch",
                "cancelled_saved",
                &[("name", &name), ("command", &command)]
            )
        );
        return Ok(0);
    }
    host_commands::start_proxy()
        .await
        .map_err(|error| phase("services", error))?;
    if host_vault
        && let Some(selection) = host_selection
        && !host_client_auth::authorize_selected(&agent, selection, false).await?
    {
        println!(
            "{}",
            cli_spec::template(
                "launch",
                "incomplete",
                &[("name", &name), ("command", &command)]
            )
        );
        return Ok(0);
    }
    if host_vault {
        host_client_auth::ready(&agent).await?;
    }
    let previous = host_lifecycle::runtime(&agent).await?;
    // Reconcile activation on the first attempt and after interrupted setup,
    // using the existing launch record rather than a second setup-state file.
    if first_policy || previous["launch_id"].is_null() {
        // Setup saves this agent in the policy. A running proxy can still be
        // waiting for its watcher to load that write; observe activation rather
        // than refusing a valid setup or replaying a policy mutation.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(
                    crate::cli_spec::template("policy_setup", "apply_uncertain", &[]).into(),
                );
            }
            let policy = crate::native_client::admin(
                &host_platform::config_path(),
                "/admin/policy/baseline",
                hyper::Method::GET,
                serde_json::Value::Null,
                remaining,
            )
            .await?;
            if policy["status"] == "active" && policy["saved_matches_active"] == true {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50).min(remaining)).await;
        }
    }
    let started = start(&agent);
    tokio::pin!(started);
    tokio::select! {
        result = &mut started => result?,
        _ = tokio::time::sleep(Duration::from_secs(2)) => {
            eprintln!("{}", cli_spec::template("launch", "wait", &[("name", &name)]));
            started.await?;
        }
    }
    let selected = host_lifecycle::runtime(&agent).await?;
    if previous["launch_id"] != selected["launch_id"] {
        host_lifecycle::set_interactive_exit(&agent, &selected, !options.keep_running)?;
    }
    let code = host_lifecycle::attach(&agent)
        .await
        .map_err(|error| phase("terminal attachment", error))?;
    host_lifecycle::finish_interactive(&agent, &selected, code).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn launch_wait_reuses_start_observation_and_refreshes_pending_commands() {
        use serde_json::{Value, json};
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
