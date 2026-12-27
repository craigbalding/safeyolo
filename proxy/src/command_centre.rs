//! Installed host identity, agent operations, and explicit Tailnet publication.
//! The native Admin listener authenticates and validates requests before these
//! fixed host commands can run. None of these helpers handles proxy traffic.

use std::{os::unix::fs::PermissionsExt, path::PathBuf};

use serde_json::{Value, json};
use tokio::sync::oneshot;

use crate::Error;

pub mod devices;
pub(crate) mod push;

#[derive(Clone)]
pub struct Host {
    root: PathBuf,
    config_path: Option<PathBuf>,
    user: Option<String>,
    instance_file: PathBuf,
    events_port: Option<u16>,
    tailnet: Option<Tailnet>,
}

#[derive(Clone)]
struct Tailnet {
    admin_port: u16,
    events_port: u16,
    state_file: PathBuf,
    allow_remote_admin_token: bool,
}

fn env_port(name: &str) -> Result<Option<u16>, Error> {
    let Some(value) = std::env::var_os(name) else {
        return Ok(None);
    };
    let port = value.to_string_lossy().parse::<u16>()?;
    if port == 0 {
        return Err(format!("{name} must be a nonzero port").into());
    }
    Ok(Some(port))
}

fn env_path(name: &str) -> Result<PathBuf, Error> {
    let path = std::env::var_os(name)
        .map(PathBuf::from)
        .ok_or_else(|| format!("{name} is required for the installed Command Centre"))?;
    if !path.is_absolute() {
        return Err(format!("{name} must be an absolute path").into());
    }
    Ok(path)
}

impl Host {
    pub fn from_config(config: &crate::Config) -> Result<Option<Self>, Error> {
        let Some(settings) = &config.native_settings else {
            return Self::from_env();
        };
        let centre = &settings.command_centre;
        if centre.enabled && centre.events_port == 0 {
            return Err("command_centre.events_port must be nonzero".into());
        }
        let tailnet = match centre.share.as_str() {
            _ if !centre.enabled => None,
            "local" => None,
            "tailnet" => {
                if centre.tailnet_admin_port == 0
                    || centre.tailnet_events_port == 0
                    || centre.tailnet_admin_port == centre.tailnet_events_port
                {
                    return Err("command_centre Tailnet ports must be nonzero and distinct".into());
                }
                Some(Tailnet {
                    admin_port: centre.tailnet_admin_port,
                    events_port: centre.tailnet_events_port,
                    state_file: config.data_dir().join("command-centre-tailnet-status.json"),
                    allow_remote_admin_token: centre.allow_remote_admin_token,
                })
            }
            _ => return Err("command_centre.share must be local or tailnet".into()),
        };
        let host = Self {
            root: config
                .native_config_dir
                .clone()
                .ok_or("configuration directory is missing")?,
            user: std::env::var("USER").ok(),
            config_path: config.native_config_path.clone(),
            instance_file: config.data_dir().join("instance_id"),
            events_port: centre.enabled.then_some(centre.events_port),
            tailnet,
        };
        Ok(Some(host))
    }

    pub(crate) fn from_env() -> Result<Option<Self>, Error> {
        let Some(_) = std::env::var_os("SAFEYOLO_OPERATOR_INSTANCE_ID_FILE") else {
            if std::env::var_os("SAFEYOLO_COMMAND_CENTRE_EVENTS_PORT").is_some()
                || std::env::var_os("SAFEYOLO_COMMAND_CENTRE_TAILNET_ADMIN_PORT").is_some()
            {
                return Err("Command Centre events require an installed instance identity".into());
            }
            return Ok(None);
        };
        let user = std::env::var("SAFEYOLO_OPERATOR_HOST_USER")
            .ok()
            .filter(|value| !value.is_empty());
        let instance_file = env_path("SAFEYOLO_OPERATOR_INSTANCE_ID_FILE")?;
        let events_port = env_port("SAFEYOLO_COMMAND_CENTRE_EVENTS_PORT")?;
        let tailnet = match env_port("SAFEYOLO_COMMAND_CENTRE_TAILNET_ADMIN_PORT")? {
            Some(admin_port) => {
                let events_port = env_port("SAFEYOLO_COMMAND_CENTRE_TAILNET_EVENTS_PORT")?
                    .ok_or("Tailnet event port is required")?;
                if admin_port == events_port {
                    return Err("Command Centre Tailnet ports must differ".into());
                }
                Some(Tailnet {
                    admin_port,
                    events_port,
                    state_file: env_path("SAFEYOLO_COMMAND_CENTRE_TAILNET_STATUS_FILE")?,
                    allow_remote_admin_token: std::env::var(
                        "SAFEYOLO_COMMAND_CENTRE_ALLOW_REMOTE_ADMIN_TOKEN",
                    )
                    .as_deref()
                        == Ok("1"),
                })
            }
            None => None,
        };
        if tailnet.is_some() && events_port.is_none() {
            return Err("Command Centre events must be enabled for Tailnet publication".into());
        }
        Ok(Some(Self {
            root: crate::host_platform::config_dir(),
            config_path: std::env::var_os("SAFEYOLO_NATIVE_CONFIG_PATH").map(PathBuf::from),
            user,
            instance_file,
            events_port,
            tailnet,
        }))
    }

    pub(crate) fn events_port(&self) -> Option<u16> {
        self.events_port
    }

    pub(crate) fn accepts_events_admin_token(&self) -> bool {
        self.tailnet
            .as_ref()
            .is_none_or(|tailnet| tailnet.allow_remote_admin_token)
    }

    pub(crate) fn browser_origin(&self) -> Result<String, Error> {
        let profile = self.tailnet_profile()?;
        let endpoint = profile["events_url"]
            .as_str()
            .and_then(|url| url.strip_prefix("wss://"))
            .and_then(|url| url.strip_suffix("/admin/events"))
            .ok_or("Published Commander listener URL unavailable.")?;
        let authority: hyper::http::uri::Authority = endpoint.parse()?;
        if authority.as_str().contains('@') {
            return Err("Invalid published Commander listener address.".into());
        }
        Ok(format!("https://{authority}"))
    }

    pub fn tailnet_profile(&self) -> Result<Value, Error> {
        let tailnet = self
            .tailnet
            .as_ref()
            .ok_or("This instance has no configured Commander Tailnet publication.")?;
        let status: Value = serde_json::from_slice(&std::fs::read(&tailnet.state_file)?)?;
        if status["state"] != "healthy"
            || status["admin_port"].as_u64() != Some(u64::from(tailnet.admin_port))
            || status["events_port"].as_u64() != Some(u64::from(tailnet.events_port))
        {
            return Err("The configured Commander Tailnet publication is unavailable.".into());
        }
        let admin_url = status["admin_url"]
            .as_str()
            .filter(|url| url.starts_with("https://"))
            .ok_or("Published Commander Admin URL is unavailable.")?;
        let events_url = status["events_url"]
            .as_str()
            .filter(|url| url.starts_with("wss://") && url.ends_with("/admin/events"))
            .ok_or("Published Commander events URL is unavailable.")?;
        Ok(json!({
            "schema": "safeyolo.commander-profile/v1",
            "transport": "tailnet",
            "instance_id": self.instance_id()?,
            "admin_url": admin_url,
            "events_url": events_url,
        }))
    }

    pub(crate) fn user(&self) -> Option<&str> {
        self.user.as_deref()
    }

    pub(crate) fn config_path(&self) -> Option<&std::path::Path> {
        self.config_path.as_deref()
    }

    pub(crate) fn executable(&self) -> Option<PathBuf> {
        let path = self.root.join("bin/safeyolo");
        // Discovery only: host-owned installed layout selects the binary.
        // No request or user-configured executable/argv is evaluated here.
        let metadata = std::fs::metadata(&path).ok()?;
        (self.root.is_absolute()
            && metadata.is_file()
            && metadata.permissions().mode() & 0o111 != 0)
            .then_some(path)
    }

    pub(crate) fn root(&self) -> &std::path::Path {
        &self.root
    }

    pub fn instance_id(&self) -> Result<String, Error> {
        let source = std::fs::read_to_string(&self.instance_file)?;
        let id = source.trim();
        if id.len() != 35
            || !id.starts_with("sy-")
            || !id[3..].bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err("durable SafeYolo instance identity is invalid".into());
        }
        Ok(id.to_owned())
    }

    pub(crate) async fn scope<T>(&self, work: impl std::future::Future<Output = T>) -> T {
        if let Some(path) = &self.config_path {
            return crate::host_platform::in_config(path.clone(), work).await;
        }
        crate::host_platform::in_instance(self.root.clone(), work).await
    }

    pub(crate) async fn agents(
        &self,
        operation: &str,
        agent_id: Option<&str>,
    ) -> Result<Value, Error> {
        // Keep the large agent lifecycle future out of the nested instance
        // scopes. Polling an Admin start on a normal Tokio worker otherwise
        // overflows its stack in unoptimized builds.
        let lifecycle = Box::pin(crate::host_lifecycle::operate(operation, agent_id));
        self.scope(lifecycle).await
    }
}

pub(crate) struct Publication {
    shutdown: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl Publication {
    pub(crate) async fn start(
        host: &Host,
        admin_local: u16,
        events_local: u16,
    ) -> Result<Option<Self>, Error> {
        let Some(tailnet) = &host.tailnet else {
            return Ok(None);
        };
        let state_file = tailnet.state_file.clone();
        let admin_target = if tailnet.allow_remote_admin_token {
            eprintln!(
                "Commander Tailnet publication accepts the host Admin token. Remove command_centre.allow_remote_admin_token to require paired devices."
            );
            admin_local
        } else {
            events_local
        };
        let mut admin = match crate::tailnet::Session::start(admin_target, tailnet.admin_port).await
        {
            Ok(admin) => admin,
            Err(error) => {
                let _ = crate::tailnet::write_state(
                    &state_file,
                    &serde_json::json!({
                        "state":"error", "enabled":true, "detail":error.to_string()
                    }),
                );
                return Err(error);
            }
        };
        let mut events =
            match crate::tailnet::Session::start(events_local, tailnet.events_port).await {
                Ok(events) => events,
                Err(error) => {
                    admin.stop().await;
                    let _ = crate::tailnet::write_state(
                        &state_file,
                        &serde_json::json!({
                            "state":"error", "enabled":true, "detail":error.to_string()
                        }),
                    );
                    return Err(error);
                }
            };
        let admin_url = admin.url("/");
        let events_url = events
            .url("/admin/events")
            .replacen("https://", "wss://", 1);
        if let Err(error) = crate::tailnet::write_state(
            &state_file,
            &serde_json::json!({
                "state":"healthy", "enabled":true,
                "admin_port":tailnet.admin_port, "events_port":tailnet.events_port,
                "admin_url":admin_url, "events_url":events_url,
                "admin_pid":admin.pid(), "events_pid":events.pid()
            }),
        ) {
            events.stop().await;
            admin.stop().await;
            return Err(error);
        }
        let (shutdown, receiver) = oneshot::channel();
        let watched_state = state_file.clone();
        let task = tokio::spawn(async move {
            tokio::select! {
                _ = receiver => {
                    events.stop().await;
                    admin.stop().await;
                    let _ = std::fs::remove_file(&watched_state);
                }
                result = admin.child_mut().wait() => {
                    events.stop().await;
                    let _ = crate::tailnet::write_state(&watched_state, &serde_json::json!({
                        "state":"error", "enabled":true,
                        "detail":format!("Command Centre admin Tailnet mapping exited: {result:?}")
                    }));
                }
                result = events.child_mut().wait() => {
                    admin.stop().await;
                    let _ = crate::tailnet::write_state(&watched_state, &serde_json::json!({
                        "state":"error", "enabled":true,
                        "detail":format!("Command Centre events Tailnet mapping exited: {result:?}")
                    }));
                }
            }
        });
        Ok(Some(Self {
            shutdown: Some(shutdown),
            task,
        }))
    }

    pub(crate) async fn stop(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        let _ = (&mut self.task).await;
    }
}

impl Drop for Publication {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
    }
}
