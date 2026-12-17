//! Best-effort host operation events in the shared SafeYolo JSONL audit log.

use std::{path::PathBuf, time::Duration};

use serde_json::Value;

use crate::{Error, audit};

fn log_settings() -> Result<(PathBuf, audit::Settings), Error> {
    if let Ok(config) = crate::native_config::read(&crate::host_platform::config_path())
        && let Some(path) = config.audit_log_path.clone()
    {
        let settings = match config.native_settings {
            Some(settings) => settings.audit.writer_settings(),
            None => audit::Settings::from_env()?,
        };
        return Ok((path, settings));
    }
    let path = std::env::var_os("SAFEYOLO_LOG_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let directory = std::env::var_os("SAFEYOLO_LOGS_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    std::env::var_os("XDG_STATE_HOME")
                        .map(PathBuf::from)
                        .unwrap_or_else(|| {
                            PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
                                .join(".local/state")
                        })
                        .join("safeyolo")
                });
            directory.join("safeyolo.jsonl")
        });
    Ok((path, audit::Settings::from_env()?))
}

pub(crate) fn write(
    agent: &str,
    event: &str,
    kind: &str,
    summary: String,
    addon: Option<&str>,
    details: Value,
) {
    let result = (|| -> Result<(), Error> {
        let (path, settings) = log_settings()?;
        let event = host_event(agent, event, kind, summary, addon, details)?;
        let writer = audit::Writer::new(path, settings);
        writer.emit(event)?;
        if !writer.shutdown(Duration::from_secs(5))? {
            return Err("host audit writer did not drain".into());
        }
        Ok(())
    })();
    if let Err(error) = result {
        eprintln!("SafeYolo host event write failed: {error}");
    }
}

fn host_event(
    agent: &str,
    event: &str,
    kind: &str,
    summary: String,
    addon: Option<&str>,
    details: Value,
) -> Result<audit::Event, Error> {
    let kind = match kind {
        "agent" => audit::Kind::Agent,
        "traffic" => audit::Kind::Traffic,
        _ => return Err("host event kind is invalid".into()),
    };
    let mut event = audit::Event::new(event, kind, audit::Severity::Low, summary);
    event.agent = Some(agent.to_owned());
    event.addon = addon.map(str::to_owned);
    event.details = details.into();
    Ok(event)
}

#[cfg(target_os = "linux")]
pub(crate) async fn write_confirmed(
    agent: &str,
    event: &str,
    kind: &str,
    summary: String,
    addon: Option<&str>,
    details: Value,
) -> Result<(), Error> {
    // Required retention must use the selected instance's audit destination.
    // An unreadable configuration must not silently select a fallback log.
    let config = crate::native_config::read(&crate::host_platform::config_path())?;
    let path = config
        .audit_log_path
        .ok_or("selected audit path is missing")?;
    let settings = match config.native_settings {
        Some(settings) => settings.audit.writer_settings(),
        None => audit::Settings::from_env()?,
    };
    let event = host_event(agent, event, kind, summary, addon, details)?;
    let writer = audit::Writer::new(path, settings);
    // Queue drainage can succeed after a disk error and stderr fallback.
    // Require this event's existing file-write receipt before retiring counters.
    let written = writer.emit_confirmed(event).await;
    // A short host command has no process-owned proxy shutdown to drain it.
    let drained = writer.shutdown(Duration::from_secs(5))?;
    written?;
    if !drained {
        return Err("host audit writer did not drain".into());
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #[tokio::test]
    async fn required_event_reports_a_failed_audit_destination() {
        let root = tempfile::tempdir().unwrap();
        let destination = root.path().join("audit-is-a-directory");
        std::fs::create_dir(&destination).unwrap();
        std::fs::write(
            root.path().join("config.toml"),
            toml::to_string(&serde_json::json!({"audit_log_path":destination})).unwrap(),
        )
        .unwrap();
        crate::host_platform::in_instance(root.path().to_owned(), async {
            let configured = crate::native_config::read(&root.path().join("config.toml")).unwrap();
            assert_eq!(configured.audit_log_path.as_ref(), Some(&destination));
            let result = super::write_confirmed(
                "alice",
                "agent.memory_limit",
                "agent",
                "Worker memory boundary stopped".into(),
                None,
                serde_json::json!({"memory_events":{"oom_kill":1}}),
            )
            .await;
            assert!(result.is_err());
            assert!(destination.is_dir());
            // A broken selected configuration cannot redirect a required
            // event to the best-effort host log and retire the counters.
            std::fs::write(root.path().join("config.toml"), "invalid = [").unwrap();
            assert!(
                super::write_confirmed(
                    "alice",
                    "agent.memory_limit",
                    "agent",
                    "Stopped".into(),
                    None,
                    serde_json::json!({"memory_events":{"oom_kill":1}}),
                )
                .await
                .is_err()
            );
        })
        .await;
    }
}
