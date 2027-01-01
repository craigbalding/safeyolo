//! Core host-lifecycle identity, policy-source, command-path, and schedule
//! schema helpers retained in `safeyolo-proxy-runtime` for core runtime
//! consumers (`signals`, `host_runs`, `jobs::scheduled`, `policy::native`,
//! `coord_rooms`, `host_agents`). Full sandbox/worker lifecycle operations live
//! in `safeyolo-host-lifecycle`.

use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use serde_json::Value;

use crate::{Error, host_agents::Agent};

#[path = "host_lifecycle/service_process.rs"]
pub mod service_process;

pub use safeyolo_audit_log::shell_quote;

/// Proxy lifecycle decisions use the activated policy. Explicit offline host
/// commands use saved configuration. Neither mode falls back to the other.
#[derive(Clone, Copy)]
pub enum PolicySource<'a> {
    Saved,
    Active(&'a crate::RuntimeState),
}

impl PolicySource<'_> {
    pub fn policy(self) -> Result<std::sync::Arc<crate::policy::Policy>, Error> {
        match self {
            Self::Active(state) => crate::active_policy(state),
            Self::Saved => Ok(std::sync::Arc::new(
                crate::policy::Policy::from_native_path(&crate::host_agents::policy_path()?)?,
            )),
        }
    }

    pub fn agents(self) -> Result<Vec<Agent>, Error> {
        match self {
            Self::Saved => crate::host_agents::list(),
            Self::Active(_) => self.policy()?.configured_agents(),
        }
    }

    pub fn validate_script(self, path: &Path) -> Result<(), Error> {
        if !path.is_file() || path.metadata()?.permissions().mode() & 0o111 == 0 {
            return Err("Host launcher is missing or not executable".into());
        }
        self.validate_path(path)
    }

    pub fn validate_path(self, path: &Path) -> Result<(), Error> {
        validate_host_path_with_agents(path, &self.agents()?)
    }

    pub fn agent(self, selected: &Agent) -> Result<Agent, Error> {
        match self {
            Self::Saved => crate::host_agents::refresh(selected),
            Self::Active(_) => self
                .policy()?
                .agent_metadata(&selected.name)?
                .filter(|agent| agent.id == selected.id)
                .ok_or_else(|| "active worker identity changed or was removed".into()),
        }
    }
}

pub fn validate_host_path_with_agents(path: &Path, agents: &[Agent]) -> Result<(), Error> {
    let path = path.canonicalize()?;
    for agent in agents {
        let directory = crate::host_platform::config_dir()
            .join("agents")
            .join(&agent.name);
        let mut writable = vec![
            directory.join("home"),
            directory.join("status"),
            directory.join("cache"),
        ];
        if let Some(folder) = &agent.folder {
            writable.push(PathBuf::from(folder));
        }
        for mount in &agent.mounts {
            let parts = mount.split(':').collect::<Vec<_>>();
            if !(parts.len() == 2 || parts.len() == 3 && parts[2] == "ro") {
                return Err("invalid agent mount metadata".into());
            }
            if parts.len() == 2 {
                writable.push(PathBuf::from(parts[0]));
            }
        }
        let context = directory.join("config-share/host-launch-context.json");
        if let Some(context) = crate::guest_commands::read_state(&context)? {
            if let Some(workspace) = context.get("workspace").and_then(Value::as_str) {
                writable.push(PathBuf::from(workspace));
            }
            if let Some(mounts) = context.get("writable_mounts") {
                let mounts = mounts.as_array().ok_or("invalid staged writable mounts")?;
                for mount in mounts {
                    writable.push(PathBuf::from(
                        mount.as_str().ok_or("invalid staged writable mount")?,
                    ));
                }
            }
        }
        if let Some(run) = crate::host_runs::read(&agent.name)?
            && !crate::host_runs::saved_process_is_dead(&run, "backend")
        {
            let shares = crate::host_mounts::recorded(&run);
            if !shares.is_null() {
                for share in shares.as_array().ok_or("invalid live mount metadata")? {
                    if share["state"] != "removed" && share["read_only"] == false {
                        writable.push(PathBuf::from(
                            share["host_path"]
                                .as_str()
                                .ok_or("invalid live mount source")?,
                        ));
                    }
                }
            }
        }
        for root in writable {
            match root.canonicalize() {
                Ok(root) if path.starts_with(&root) => {
                    return Err("Protected host path is inside an agent-writable mount".into());
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub use safeyolo_coord_client::process_identity::process_token;
#[cfg(target_os = "macos")]
pub fn process_token(pid: i64) -> Option<String> {
    crate::host_platform::macos_process_token(pid)
}

pub fn current_instance_command() -> Result<String, Error> {
    instance_command(false)
}

/// Recovery instructions can outlive the invoking shell and its instance defaults.
pub fn recovery_command() -> Result<String, Error> {
    instance_command(true)
}

fn instance_command(explicit: bool) -> Result<String, Error> {
    use std::os::unix::fs::MetadataExt;
    let executable = std::env::current_exe()?;
    let identity = std::fs::metadata(&executable)?;
    let on_path = std::env::var_os("PATH").is_some_and(|paths| {
        std::env::split_paths(&paths)
            .map(|path| path.join("safeyolo"))
            .find(|path| path.is_file())
            .is_some_and(|path| {
                std::fs::metadata(path).is_ok_and(|other| {
                    other.dev() == identity.dev() && other.ino() == identity.ino()
                })
            })
    });
    let command = if on_path {
        "safeyolo".into()
    } else {
        shell_quote(&executable.to_string_lossy())
    };
    let selected = crate::host_platform::config_path();
    let inferred = std::env::var_os("SAFEYOLO_NATIVE_CONFIG_PATH")
        .map(PathBuf::from)
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "toml")
        })
        .or_else(|| {
            std::env::var_os("SAFEYOLO_CONFIG_DIR")
                .or_else(|| std::env::var_os("SAFEYOLO_HOME"))
                .map(|path| PathBuf::from(path).join("config.toml"))
        })
        .or_else(|| {
            executable
                .ancestors()
                .skip(1)
                .find(|directory| {
                    directory.join("config.toml").is_file()
                        && directory.join("bin/safeyolo").is_file()
                })
                .map(|directory| directory.join("config.toml"))
        })
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
                .join(".safeyolo/config.toml")
        });
    let same = |a: &Path, b: &Path| {
        a.canonicalize().unwrap_or_else(|_| a.to_owned())
            == b.canonicalize().unwrap_or_else(|_| b.to_owned())
    };
    if !explicit && same(&selected, &inferred) {
        return Ok(command);
    }
    Ok(
        if selected
            .file_name()
            .is_some_and(|name| name == "config.toml")
        {
            format!(
                "{command} --instance-dir {}",
                shell_quote(
                    &selected
                        .parent()
                        .ok_or("configuration has no directory")?
                        .to_string_lossy()
                )
            )
        } else {
            format!(
                "{command} --config {}",
                shell_quote(&selected.to_string_lossy())
            )
        },
    )
}

pub mod scheduled {
    //! Core scheduled-lifecycle configuration schema, work deferral query, and
    //! JetStream schedule stream/publish helpers shared with `jobs::scheduled`,
    //! `policy::native`, `host_agents`, and `coord_rooms::work`.

    use std::path::Path;

    use rusqlite::{Connection, OptionalExtension};
    use serde::{Deserialize, Serialize};
    use serde_json::{Value, json};

    use crate::{Error, coord_rooms};

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum Mode {
        OnDemand,
        Continuous,
        Scheduled,
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Configuration {
        pub mode: Mode,
        #[serde(default)]
        pub paused: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub schedule: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub timezone: Option<String>,
        /// An elapsed window measured from broker occurrence time.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub window_seconds: Option<u64>,
        /// An elapsed limit measured from the selected activation.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub stop_after_seconds: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub stop_by: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub completion_room: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub completion_check: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub completion_require: Option<crate::policy::checks::Condition>,
        /// Explicit operator-selected future Work in the same room.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub completion_excluded_work_ids: Vec<String>,
    }

    pub fn now() -> i64 {
        (crate::circuit_runtime::now() * 1000.0) as i64
    }

    pub fn timestamp(value: &str) -> Result<i64, Error> {
        let at =
            time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339)?;
        Ok(i64::try_from(at.unix_timestamp_nanos() / 1_000_000)?)
    }

    pub fn cutoff(
        config: &Configuration,
        occurrence_at: i64,
        activated_at: i64,
    ) -> Result<Option<i64>, Error> {
        let add = |start: i64, seconds: u64| -> Result<i64, Error> {
            start
                .checked_add(
                    i64::try_from(seconds)?
                        .checked_mul(1000)
                        .ok_or("lifecycle interval exceeds the host clock")?,
                )
                .ok_or_else(|| "lifecycle interval exceeds the host clock".into())
        };
        let mut limits = Vec::new();
        if let Some(seconds) = config.window_seconds {
            limits.push(add(occurrence_at, seconds)?);
        }
        if let Some(seconds) = config.stop_after_seconds {
            limits.push(add(activated_at, seconds)?);
        }
        if let Some(at) = &config.stop_by {
            limits.push(timestamp(at)?);
        }
        Ok(limits.into_iter().min())
    }

    pub fn configuration(value: &Value) -> Result<Configuration, Error> {
        let config: Configuration = serde_json::from_value(value.clone())?;
        if (config.mode == Mode::Scheduled) != config.schedule.is_some()
            || config
                .schedule
                .as_ref()
                .is_some_and(|s| s.trim().is_empty())
            || config
                .timezone
                .as_ref()
                .is_some_and(|s| s.trim().is_empty())
            || (config.schedule.as_ref().is_some_and(|s| {
                !s.starts_with('@')
                    || matches!(
                        s.as_str(),
                        "@daily"
                            | "@hourly"
                            | "@weekly"
                            | "@monthly"
                            | "@yearly"
                            | "@annually"
                            | "@midnight"
                    )
            }) && config.timezone.is_none())
            || (config.window_seconds.is_some() && config.mode != Mode::Scheduled)
            || config.window_seconds == Some(0)
            || config.stop_after_seconds == Some(0)
        {
            return Err("lifecycle needs a scheduled expression only in scheduled mode, an explicit timezone for calendar schedules, and positive selected limits".into());
        }
        if let Some(boundary) = &config.stop_by {
            timestamp(boundary)?;
        }
        let completion = [
            config.completion_room.is_some(),
            config.completion_check.is_some(),
            config.completion_require.is_some(),
        ];
        if completion.iter().any(|s| *s) && !completion.iter().all(|s| *s) {
            return Err("checked self-stop needs completion_room, completion_check and completion_require together".into());
        }
        if !config.completion_excluded_work_ids.is_empty() && config.completion_room.is_none() {
            return Err("future Work exclusions require a selected completion scope".into());
        }
        if config
            .completion_room
            .as_ref()
            .is_some_and(|s| s.is_empty())
            || config
                .completion_check
                .as_ref()
                .is_some_and(|s| s.is_empty())
        {
            return Err("completion room and check must be nonempty".into());
        }
        if let (Some(name), Some(condition)) =
            (&config.completion_check, &config.completion_require)
        {
            let mut names = std::collections::BTreeSet::new();
            condition.names(&mut names);
            if names != std::collections::BTreeSet::from([name.clone()]) {
                return Err(
                    "completion_require must use only the selected completion_check".into(),
                );
            }
        }
        if let Some(deadline) = cutoff(&config, now(), now())? {
            time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(deadline) * 1_000_000)?;
        }
        Ok(config)
    }

    /// Calendar syntax and timezone names are validated by native NATS on adoption.
    pub fn validate_schedule(schedule: &str, timezone: Option<&str>) -> Result<(), Error> {
        configuration(&json!({"mode":"scheduled","schedule":schedule,"timezone":timezone}))?;
        Ok(())
    }

    pub fn load(conn: &Connection, agent_id: &str) -> Result<Option<Value>, Error> {
        let row: Option<String> = conn
            .query_row(
                "SELECT document_json FROM coord_lifecycle WHERE agent_id=?1",
                [agent_id],
                |r| r.get(0),
            )
            .optional()?;
        row.map(|s| Ok(serde_json::from_str(&s)?)).transpose()
    }

    /// Scope closure defers new claims. Deliveries remain visible to the existing
    /// supervisor checkpoint, so shutdown cannot consume and lose an assignment.
    pub fn work_deferred(conn: &Connection, agent_id: &str, room_id: &str) -> Result<bool, Error> {
        Ok(load(conn, agent_id)?.is_some_and(|s| {
            matches!(
                s["phase"].as_str(),
                Some("closing" | "stopped" | "failed" | "interrupted")
            ) && s["completion_room_id"] == room_id
        }))
    }

    pub mod broker {
        use super::*;
        use async_nats::jetstream::stream;

        pub const STREAM: &str = "SY_LIFECYCLE";
        pub const PREFIX: &str = "SY_LIFECYCLE";

        #[doc(hidden)]
        pub async fn stream(root: &Path) -> Result<stream::Stream, Error> {
            let js = coord_rooms::jetstream(root).await?;
            Ok(js
                .get_or_create_stream(stream::Config {
                    name: STREAM.into(),
                    subjects: vec![format!("{PREFIX}.>")],
                    allow_message_schedules: true,
                    allow_message_ttl: true,
                    ..Default::default()
                })
                .await?)
        }

        pub async fn publish(
            root: &Path,
            subject: String,
            target: String,
            pattern: &str,
            timezone: Option<&str>,
            value: &Value,
        ) -> Result<(), Error> {
            let js = coord_rooms::jetstream(root).await?;
            let mut headers = async_nats::HeaderMap::new();
            headers.insert("Nats-Schedule", pattern);
            headers.insert("Nats-Schedule-Target", target);
            headers.insert("Nats-Schedule-TTL", "never");
            if let Some(zone) = timezone {
                headers.insert("Nats-Schedule-Time-Zone", zone);
            }
            js.publish_with_headers(subject, headers, serde_json::to_vec(value)?.into())
                .await?
                .await?;
            Ok(())
        }
    }
}
