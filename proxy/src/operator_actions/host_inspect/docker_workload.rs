use crate::operator_actions::service_triage::linux::command;
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize, PartialEq, Eq)]
pub(super) struct Container {
    id: String,
    pub(super) pid: u32,
    pub(super) status: String,
    started_at: String,
    exit_code: i32,
    restart_count: u64,
}

pub(super) async fn available() -> bool {
    if !std::path::Path::new("/usr/bin/docker").is_file() {
        return false;
    }
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        tokio::net::UnixStream::connect("/var/run/docker.sock"),
    )
    .await
    .is_ok_and(|connection| connection.is_ok())
}

pub(super) async fn inspect(id: &str) -> Result<Container, &'static str> {
    if !available().await {
        return Err("Local Docker inspection is unavailable to the SafeYOLO host account");
    }
    let output = command("/usr/bin/docker", &[
        "--config", "/var/empty/safeyolo-docker-client", "--host", "unix:///var/run/docker.sock",
        "inspect", "--type", "container", "--format",
        r#"{"id":{{json .Id}},"pid":{{json .State.Pid}},"status":{{json .State.Status}},"started_at":{{json .State.StartedAt}},"exit_code":{{json .State.ExitCode}},"restart_count":{{json .RestartCount}}}"#,
        "--", id,
    ]).await?;
    let container: Container =
        serde_json::from_str(&output).map_err(|_| "Container observation unavailable")?;
    if container.id != id
        || !matches!(
            container.status.as_str(),
            "created" | "running" | "paused" | "restarting" | "removing" | "exited" | "dead"
        )
    {
        return Err("Container runtime returned a different identity or invalid state");
    }
    Ok(container)
}

async fn recent_exit(id: &str) -> Option<i32> {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let since = (now - 86_400).to_string();
    let until = now.to_string();
    let filter = format!("container={id}");
    let output = command(
        "/usr/bin/docker",
        &[
            "--config",
            "/var/empty/safeyolo-docker-client",
            "--host",
            "unix:///var/run/docker.sock",
            "events",
            "--since",
            &since,
            "--until",
            &until,
            "--filter",
            "type=container",
            "--filter",
            &filter,
            "--filter",
            "event=die",
            "--format",
            r#"{"id":{{json .Actor.ID}},"exit":{{json (index .Actor.Attributes "exitCode")}}}"#,
        ],
    )
    .await
    .ok()?;
    output.lines().rev().find_map(|line| {
        let entry: Value = serde_json::from_str(line).ok()?;
        if entry["id"] != id {
            return None;
        }
        entry["exit"].as_str()?.parse().ok()
    })
}

pub(super) async fn state(id: &str) -> Result<Value, &'static str> {
    let container = inspect(id).await?;
    let (exit, source) = if matches!(container.status.as_str(), "exited" | "dead" | "restarting") {
        (Some(container.exit_code), Some("docker_state"))
    } else if container.restart_count > 0 {
        let exit = recent_exit(id).await;
        (exit, exit.map(|_| "docker_recent_events"))
    } else {
        (None, None)
    };
    if inspect(id).await? != container {
        return Err("The approved container changed during inspection");
    }
    Ok(
        json!({"container_id":id,"state":container.status,"restart_count":container.restart_count,
        "last_exit_code":exit,"last_exit_source":source}),
    )
}
