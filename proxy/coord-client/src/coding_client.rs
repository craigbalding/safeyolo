//! Native client configuration and fresh, agent-bound gateway authentication.

use crate::client_observations::{Auth, Stage, Trace};
use std::{ffi::OsString, os::unix::process::CommandExt, path::Path, time::Duration};

use serde_json::{Value, json};
use toml_edit::{DocumentMut, Item, Table, value};

use crate::{
    Error,
    coord_setup::{directory, read_text, safe},
};

pub const HELP: &str = "safeyolo-coord client-auth HOME codex|claude client|host-vault [--remove-guest-auth]\nsafeyolo-coord client-exec codex|claude -- COMMAND [ARGS...]\nConfiguration runs on the host for a stopped agent. Host-vault selection stores no tokens in configuration. Retained client authentication requires explicit removal or continued client-held use. client-exec fetches a fresh scoped token through the guest's existing Agent API at each launch. It does not retry model requests or unlock storage.";

fn check_client(client: &str) -> Result<(), Error> {
    if !matches!(client, "codex" | "claude") {
        return Err("select codex or claude".into());
    }
    Ok(())
}

fn codex_config(home: &Path) -> Result<DocumentMut, Error> {
    if !safe(&home.join(".codex"), true, None)? {
        return Ok(DocumentMut::new());
    }
    let path = home.join(".codex/config.toml");
    if !safe(&path, false, None)? {
        return Ok(DocumentMut::new());
    }
    read_text(&path)?
        .parse()
        .map_err(|_| "invalid Codex config.toml; repair it before changing authentication".into())
}

fn claude_config(home: &Path) -> Result<Value, Error> {
    if !safe(&home.join(".claude"), true, None)? {
        return Ok(json!({}));
    }
    let path = home.join(".claude/settings.json");
    if !safe(&path, false, None)? {
        return Ok(json!({}));
    }
    let document: Value = serde_json::from_str(&read_text(&path)?)
        .map_err(|_| "invalid Claude settings.json; repair it before changing authentication")?;
    if !document.is_object() || document.get("env").is_some_and(|env| !env.is_object()) {
        return Err("Claude settings and env must be objects".into());
    }
    Ok(document)
}

const CLAUDE_AUTH_ENV: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "ANTHROPIC_BASE_URL",
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_USE_FOUNDRY",
];

/// Read names only for diagnostics. Never return authentication contents.
pub fn conflicts(home: &Path, client: &str) -> Result<Vec<String>, Error> {
    check_client(client)?;
    if !safe(
        &home.join(if client == "codex" {
            ".codex"
        } else {
            ".claude"
        }),
        true,
        None,
    )? {
        return Ok(Vec::new());
    }
    let path = if client == "codex" {
        ".codex/auth.json"
    } else {
        ".claude/.credentials.json"
    };
    let mut found = Vec::new();
    match std::fs::symlink_metadata(home.join(path)) {
        Ok(_) => found.push(path.into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    if client == "claude" {
        let config = claude_config(home)?;
        if config.get("apiKeyHelper").is_some() {
            found.push("settings.json:apiKeyHelper".into());
        }
        for name in CLAUDE_AUTH_ENV {
            if config["env"].get(name).is_some() {
                found.push(format!("settings.json:env.{name}"));
            }
        }
    }
    Ok(found)
}

pub fn selected(home: &Path, client: &str) -> Result<bool, Error> {
    check_client(client)?;
    Ok(if client == "codex" {
        let config = codex_config(home)?;
        config.get("model_provider").and_then(Item::as_str) == Some("safeyolo")
    } else {
        claude_config(home)?["env"]["SAFEYOLO_CLIENT_AUTH"] == "host-vault"
    })
}

/// Compose the existing configuration owners. An explicit removal applies only
/// to the listed client authentication; other settings and denies survive.
pub fn configure(home: &Path, client: &str, mode: &str, remove: bool) -> Result<(), Error> {
    check_client(client)?;
    if !matches!(mode, "client" | "host-vault") {
        return Err("authentication must be client or host-vault".into());
    }
    safe(home, true, None)?
        .then_some(())
        .ok_or("agent home is missing")?;
    let directory_path = home.join(if client == "codex" {
        ".codex"
    } else {
        ".claude"
    });
    directory(&directory_path)?;
    let conflicts = conflicts(home, client)?;
    if mode == "host-vault" && !conflicts.is_empty() && !remove {
        return Err(format!("retained {client} authentication: {}; keep client-held authentication or explicitly select --remove-guest-auth to remove these inputs", conflicts.join(", ")).into());
    }
    // Validate the whole document before any removal. Never follow a guest
    // authentication symlink or delete a directory while running on the host.
    let auth = directory_path.join(if client == "codex" {
        "auth.json"
    } else {
        ".credentials.json"
    });
    if remove {
        safe(&auth, false, None)?;
    }
    if client == "codex" {
        let mut config = codex_config(home)?;
        if mode == "host-vault" {
            config["forced_chatgpt_auth"] = value(false);
            config["model_provider"] = value("safeyolo");
            if config.get("model_providers").is_none() {
                config["model_providers"] = Item::Table(Table::new());
            }
            let inline = config["model_providers"].as_inline_table().is_some();
            let providers = config["model_providers"]
                .as_table_like_mut()
                .ok_or("Codex model_providers must be a table")?;
            if providers.get("safeyolo").is_none() {
                providers.insert(
                    "safeyolo",
                    if inline {
                        value(toml_edit::InlineTable::new())
                    } else {
                        Item::Table(Table::new())
                    },
                );
            }
            let provider = providers
                .get_mut("safeyolo")
                .unwrap()
                .as_table_like_mut()
                .ok_or("Codex safeyolo provider must be a table")?;
            for (key, text) in [
                ("name", "SafeYolo ChatGPT subscription"),
                ("base_url", "https://chatgpt.com/backend-api/codex"),
                ("env_key", "SAFEYOLO_CODEX_GATEWAY_TOKEN"),
                ("wire_api", "responses"),
            ] {
                provider.insert(key, value(text));
            }
            provider.insert("requires_openai_auth", value(false));
            provider.insert("supports_websockets", value(false));
        } else if config.get("model_provider").and_then(Item::as_str) == Some("safeyolo") {
            config["model_provider"] = value("openai");
            config["forced_chatgpt_auth"] = value(true);
        }
        if remove && mode == "host-vault" && auth.try_exists()? {
            std::fs::remove_file(&auth)?;
        }
        let path = directory_path.join("config.toml");
        crate::coord_supervisor::atomic_write(&path, config.to_string().as_bytes(), 0o600)?;
        // Keep the existing provenance/MCP setup owner authoritative.
        codex_state_after_selection(home, mode)?;
    } else {
        let mut config = claude_config(home)?;
        if config.get("env").is_none() {
            config["env"] = json!({});
        }
        if mode == "host-vault" {
            config.as_object_mut().unwrap().remove("apiKeyHelper");
            let env = config["env"].as_object_mut().unwrap();
            for name in CLAUDE_AUTH_ENV {
                env.remove(*name);
            }
            env.insert("SAFEYOLO_CLIENT_AUTH".into(), json!("host-vault"));
        } else {
            config["env"]
                .as_object_mut()
                .unwrap()
                .remove("SAFEYOLO_CLIENT_AUTH");
        }
        if remove && mode == "host-vault" && auth.try_exists()? {
            std::fs::remove_file(&auth)?;
        }
        crate::state_files::write_json(&directory_path.join("settings.json"), &config)?;
    }
    Ok(())
}

fn codex_state_after_selection(home: &Path, mode: &str) -> Result<(), Error> {
    // Explicitly selecting host-vault custody supersedes an old provenance
    // marker, without reading or copying the removed login.
    if mode == "host-vault" {
        crate::coord_setup::codex_state(home, None, false, Some("reset"))?;
    }
    crate::coord_setup::codex_state(home, None, false, None)
}

pub async fn exec(client: &str, command: &[OsString]) -> Result<(), Error> {
    let executable = command
        .first()
        .ok_or("client-exec needs a command after --")?;
    let mut trace = Trace::guest(client, None);
    let mut process = std::process::Command::new(executable);
    // client-exec also accepts arbitrary credential-consuming commands. Only
    // the native Codex command understands this CLI configuration default.
    if client == "codex"
        && Path::new(executable)
            .file_name()
            .is_some_and(|name| name == "codex")
    {
        process.args(
            codex_api_key_arguments(&command[1..])
                .inspect_err(|_| trace.event(Stage::SetupFailed, None))?,
        );
    }
    process.args(&command[1..]);
    authenticate(&mut process, client, &mut trace).await?;
    crate::client_setup::run(client, "ready", &[]).await?;
    let error = process.exec();
    trace.event(Stage::ExecFailed, None);
    Err(error.into())
}

fn has_codex_profile_argument(args: &[OsString]) -> bool {
    let mut configuration_value = false;
    for arg in args.iter().take_while(|arg| arg.as_os_str() != "--") {
        let arg = arg.to_string_lossy();
        if arg.starts_with("-p") || arg == "--profile" || arg.starts_with("--profile=") {
            return true;
        }
        let setting = if configuration_value {
            Some(arg.as_ref())
        } else {
            arg.strip_prefix("--config=")
                .or_else(|| arg.strip_prefix("-c"))
        };
        if setting.is_some_and(|setting| {
            setting
                .split_once('=')
                .is_some_and(|(name, _)| name.trim() == "profile")
        }) {
            return true;
        }
        configuration_value = arg == "-c" || arg == "--config";
    }
    false
}

pub(crate) fn codex_api_key_arguments(args: &[OsString]) -> Result<&'static [&'static str], Error> {
    let home = std::path::PathBuf::from(std::env::var_os("HOME").ok_or("HOME is missing")?);
    let config = codex_config(&home)?;
    if config.get("openai_base_url").is_none()
        && config.get("profile").is_none()
        && !has_codex_profile_argument(args)
        && std::env::var_os("OPENAI_BASE_URL").is_none()
        && config
            .get("model_provider")
            .and_then(Item::as_str)
            .is_none_or(|provider| provider == "openai")
        && crate::client_login::codex_api_key(&home.join(".codex/auth.json"))
    {
        // Codex 0.172's implicit provider sends API-key model discovery to
        // ChatGPT. An explicit API endpoint uses its bundled models instead.
        // Prepend this default so later explicit CLI overrides still win.
        return Ok(&["-c", "openai_base_url=\"https://api.openai.com/v1\""]);
    }
    Ok(&[])
}

/// Both an interactive client launch and a bounded native Codex invocation
/// obtain their own current token. Nothing is delivered into a running client.
pub(crate) async fn authenticate(
    process: &mut std::process::Command,
    client: &str,
    trace: &mut Trace,
) -> Result<(), Error> {
    let home = std::path::PathBuf::from(std::env::var_os("HOME").ok_or("HOME is missing")?);
    if selected(&home, client).inspect_err(|_| trace.event(Stage::SetupFailed, None))? {
        trace.auth = Auth::HostVault;
        if !conflicts(&home, client)
            .inspect_err(|_| trace.event(Stage::SetupFailed, None))?
            .is_empty()
        {
            trace.event(Stage::AuthConflict, None);
            return Err("retained client authentication needs an explicit host decision; stop the agent and run agent auth NAME, then relaunch".into());
        }
        let mut services = crate::coord_tools::Client::default().request(
            hyper::Method::GET, "/gateway/services", Value::Null, Duration::from_secs(15),
        ).await.inspect_err(|error| {
            trace.event(Stage::TokenUnavailable, None);
            if error.downcast_ref::<crate::agent_http::ApiError>().is_some_and(|error| error.status == 428) {
                trace.event(Stage::ApprovalRequired, None);
                eprintln!("SafeYolo {client}: the gateway returned an approval requirement. Review it in the host approval controls. No permission was granted and no request is replayed.");
            }
        }).map_err(|_| "gateway token unavailable; inspect agent auth NAME --json and pending approvals on the host, then relaunch; no client request was sent")?;
        let token = services["authorized"][client]["token"]
            .as_str()
            .filter(|token| token.starts_with("sgw_") && !token.chars().any(char::is_whitespace))
            .map(safeyolo_inspection::secret::Secret::new);
        safeyolo_python_json::wipe_json(&mut services);
        let token = token.ok_or_else(|| { trace.event(Stage::AuthorizationMissing,None); "selected client service is not authorized; run agent auth NAME on the host, then relaunch" })?;
        if client == "codex" {
            for name in ["OPENAI_API_KEY", "CODEX_API_KEY", "OPENAI_BASE_URL"] {
                process.env_remove(name);
            }
            process.env("SAFEYOLO_CODEX_GATEWAY_TOKEN", token.expose_secret());
        } else {
            for name in CLAUDE_AUTH_ENV {
                process.env_remove(name);
            }
            process.env("CLAUDE_CODE_OAUTH_TOKEN", token.expose_secret());
        }
        eprintln!(
            "SafeYolo: current scoped {client} token loaded. Provider validity is unknown until a request succeeds. If access changes, stop/relaunch the client to fetch a new token. Inspect each pending network, credential or route approval separately; requests are never replayed."
        );
    } else {
        trace.auth = Auth::ClientManaged;
    }
    trace.event(Stage::SetupComplete, None);
    Ok(())
}
