//! The same supervisor with its checkpoint and decisions owned by the host.
//! Harnesses still execute in their existing sandbox and credential context.
use super::*;
use crate::{
    Error,
    coord_tools::{Client, text},
};
use crate::{coord_rooms::work, host_platform};
use rusqlite::OptionalExtension;
use safeyolo_coord_timeline::supervisor::Report;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Clone)]
pub struct Host {
    root: PathBuf,
    name: String,
    agent_id: String,
    launch_id: String,
    generation: String,
    dispatcher_pid: i64,
    dispatcher_token: String,
}

/// Standalone guest supervisors remain participant reports. Factory selection
/// supplies a protected host config and one authoritative host checkpoint.
pub(crate) fn paths(root: &Path, name: &str) -> (PathBuf, PathBuf, bool) {
    let directory = root.join("agents").join(name);
    let config = directory.join("coord-supervisor-config.json");
    if config.is_file() {
        (config, state_path(root, name), true)
    } else {
        let guest = directory.join("home/.safeyolo");
        (
            guest.join("coord-supervisor.json"),
            guest.join("coord-supervisor-state.json"),
            false,
        )
    }
}

pub(crate) fn state_path(root: &Path, name: &str) -> PathBuf {
    root.join("agents")
        .join(name)
        .join("coord-supervisor-state.json")
}

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

impl Host {
    pub(crate) fn new(root: &Path, name: &str, record: &Value) -> Result<Self, Error> {
        let context = crate::guest_commands::read_state(
            &root
                .join("agents")
                .join(name)
                .join("config-share/host-launch-context.json"),
        )?
        .ok_or("host launch context is missing")?;
        let host = Self {
            root: root.into(),
            name: name.into(),
            agent_id: text(record, "agent_id")?.into(),
            launch_id: text(record, "launch_id")?.into(),
            generation: text(&context, "generation")?.into(),
            dispatcher_pid: record["dispatcher_pid"]
                .as_i64()
                .ok_or("host dispatcher PID is missing")?,
            dispatcher_token: text(record, "dispatcher_token")?.into(),
        };
        host.verify_run()?;
        Ok(host)
    }

    pub(super) fn verify(&self) -> Result<(), Error> {
        self.verify_run()?;
        let record = self.launch()?;
        if self.dispatcher_pid != i64::from(std::process::id())
            || crate::host_lifecycle::process_token(self.dispatcher_pid).as_deref()
                != Some(&self.dispatcher_token)
            || !crate::host_lifecycle::process_matches(&record, "runner_pid", "runner_token")
        {
            return Err("host supervisor launch owner exited".into());
        }
        Ok(())
    }

    fn launch(&self) -> Result<Value, Error> {
        crate::guest_commands::read_state(
            &self
                .root
                .join("agents")
                .join(&self.name)
                .join("current-launch.json"),
        )?
        .ok_or_else(|| "host supervisor launch disappeared".into())
    }

    fn verify_run(&self) -> Result<(), Error> {
        let record = self.launch()?;
        let context = crate::guest_commands::read_state(
            &self
                .root
                .join("agents")
                .join(&self.name)
                .join("config-share/host-launch-context.json"),
        )?
        .ok_or("host launch context is missing")?;
        if record["agent_id"] != self.agent_id
            || record["launch_id"] != self.launch_id
            || record["supervisor_origin"] != "host"
            || record["dispatcher_pid"].as_i64() != Some(self.dispatcher_pid)
            || record["dispatcher_token"].as_str() != Some(&self.dispatcher_token)
            || context["generation"] != self.generation
            || context["agent_id"] != self.agent_id
        {
            return Err("host supervisor launch or sandbox generation changed".into());
        }
        if !crate::host_agents::list()?
            .iter()
            .any(|a| a.name == self.name && a.id == self.agent_id)
        {
            return Err("host supervisor agent identity changed".into());
        }
        crate::host_lifecycle::validate_host_path(
            &self.root.join("agents").join(&self.name).canonicalize()?,
        )?;
        crate::host_lifecycle::validate_host_script(
            &self.root.join("bin/safeyolo").canonicalize()?,
        )?;
        Ok(())
    }

    pub(super) async fn preflight(&self, args: &[OsString]) -> Result<(), Error> {
        self.verify()?;
        let args = args
            .iter()
            .map(|a| {
                a.to_str()
                    .map(quote)
                    .ok_or("factory harness argument must be UTF-8")
            })
            .collect::<Result<Vec<_>, _>>()?
            .join(" ");
        let command = format!("/home/agent/.safeyolo/safeyolo-coord preflight -- {args}");
        let output =
            host_platform::guest_command_output(&self.name, &command, Duration::from_secs(40))
                .await?;
        if !output.status.success() {
            return Err(format!(
                "guest harness preflight failed: {}",
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }
        Ok(())
    }

    pub(super) fn client_trace(&self, id: &str, client: &str) -> crate::client_observations::Trace {
        crate::client_observations::Trace::new(
            Some(self.root.join("agents").join(&self.name)),
            self.generation.clone(),
            Some(self.launch_id.clone()),
            Some(id),
            client,
        )
    }

    pub(super) fn generation(&self) -> &str {
        &self.generation
    }

    pub(super) async fn spawn(
        &self,
        state: &mut State,
        path: &Path,
        args: &[OsString],
        resuming: bool,
    ) -> Result<tokio::process::Child, Error> {
        self.verify()?;
        let invocation = state
            .invocation
            .as_ref()
            .ok_or("invocation checkpoint is missing")?
            .observation
            .id
            .clone();
        let args = args
            .iter()
            .map(|a| {
                a.to_str()
                    .map(quote)
                    .ok_or("factory harness argument must be UTF-8")
            })
            .collect::<Result<Vec<_>, _>>()?
            .join(" ");
        let command = format!(
            "export SAFEYOLO_CLIENT_LAUNCH_ID={} SAFEYOLO_GUEST_LAUNCH_ID={} SAFEYOLO_HOST_INVOCATION={} SAFEYOLO_HOST_THREAD={} SAFEYOLO_HOST_RESUMING={} SAFEYOLO_HOST_GENERATION={}; exec /home/agent/.safeyolo-command {args}",
            quote(&self.launch_id),
            quote(&invocation),
            quote(&invocation),
            quote(state.thread_id.as_deref().unwrap_or("")),
            if resuming { "1" } else { "0" },
            quote(&self.generation)
        );
        self.guest_control("harness-prepare", &invocation).await?;
        state.invocation.as_mut().unwrap().mark_guest_prepared();
        state.save(path)?;
        // This is the existing sandbox transport, with privately owned pipes.
        Ok(
            host_platform::spawn_guest_command_with_output(&self.name, &command, true, true)
                .await?,
        )
    }

    async fn guest_control(&self, operation: &str, invocation: &str) -> Result<(), Error> {
        self.verify_run()?;
        let command = format!(
            "/home/agent/.safeyolo/safeyolo-coord {operation} {} {}",
            quote(&self.generation),
            quote(invocation)
        );
        let output =
            host_platform::guest_command_output(&self.name, &command, Duration::from_secs(20))
                .await?;
        if !output.status.success() {
            return Err(format!(
                "guest invocation {operation} failed; cleanup is unverified: {}",
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }
        Ok(())
    }

    pub(super) async fn stop_invocation(&self, state: &State) -> Result<(), Error> {
        let Some(invocation) = &state.invocation else {
            return Ok(());
        };
        self.verify_run()?;
        // Fence the transport before the guest cleanup fence: a delayed exec
        // must not start another relay after cleanup returned.
        if let Some(owned) = &state.owned_process {
            stop_transport(owned).await?;
        }
        if invocation.guest_prepared() && invocation.host_generation() == Some(&self.generation) {
            self.guest_control("harness-stop", &invocation.observation.id)
                .await?;
        }
        Ok(())
    }

    pub(super) async fn record(
        &self,
        room: String,
        report: Report,
        blocker: Option<BlockingInvocation>,
    ) {
        let host = self.clone();
        let result = tokio::task::spawn_blocking(move || {
            host.verify()?;
            let mut conn = crate::coord_rooms::open(&host.root)?;
            conn.busy_timeout(Duration::from_millis(50))?;
            let tx = conn.transaction()?;
            let actor = work::Actor::Agent(&host.agent_id);
            let room_id = work::authorize(&tx, &room, actor, true)?;
            // Same canonical-action validation as participant observations.
            for value in report.actions() {
                let action: work::actions::Action = serde_json::from_value(value.clone())?;
                let revision: Option<String> = tx.query_row("SELECT document_json FROM coord_work_revisions WHERE room_id=?1 AND work_id=?2 AND version=?3",
                    rusqlite::params![room_id,action.work_id,action.work_version], |r|r.get(0)).optional()?;
                let historical: work::Work = serde_json::from_str(&revision.ok_or("supervisor action revision is unavailable")?)?;
                if !work::actions::for_work(&tx, &historical, actor)?.contains(&action) {
                    return Err("supervisor action does not belong to the launched participant".into());
                }
            }
            let received = (time::OffsetDateTime::now_utc().unix_timestamp_nanos()/1_000_000) as i64;
            safeyolo_coord_timeline::supervisor::record_host(&tx, &room_id, &host.agent_id, &report, received, blocker.as_ref().map(|b|(b.id.as_str(),b.work_id.as_deref())))
                .map_err(|e|e.1)?;
            host.verify()?;
            tx.commit()?;
            Ok::<_,Error>(())
        }).await;
        if !matches!(&result, Ok(Ok(()))) {
            eprintln!(
                "protected supervisor observation unavailable: {result:?}; work continues with partial coverage"
            );
        }
    }
}

fn signal_host_process(owned: &Owned, number: i32) -> Result<(), Error> {
    #[cfg(target_os = "linux")]
    {
        terminate(owned, number)
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Same birth-identity check as the existing macOS launch owner.
        if crate::host_lifecycle::process_token(i64::from(owned.pid)).as_deref()
            == Some(&owned.token)
            && unsafe { libc::kill(owned.pid, number) } != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }
}

/// A transport identity is host-observed. Guest descendants are separately
/// owned by the guest relay; killing SSH/runsc alone never proves their exit.
async fn stop_transport(owned: &Owned) -> Result<(), Error> {
    let matches = || {
        crate::host_lifecycle::process_token(i64::from(owned.pid)).as_deref() == Some(&owned.token)
    };
    if matches() {
        signal_host_process(owned, libc::SIGTERM)?;
    }
    let mut deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut killed = false;
    while matches() {
        if tokio::time::Instant::now() >= deadline {
            if killed {
                return Err(
                    "guest transport did not stop; its host checkpoint was retained".into(),
                );
            }
            signal_host_process(owned, libc::SIGKILL)?;
            killed = true;
            deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Ok(())
}

/// Move current progress only at stopped preparation. Participant-written
/// observations and guest PIDs are never imported as protected host facts.
pub(crate) fn retain_checkpoint(root: &Path, name: &str) -> Result<(), Error> {
    let path = state_path(root, name);
    if path.try_exists()? {
        return Ok(());
    }
    let source = root
        .join("agents")
        .join(name)
        .join("home/.safeyolo/coord-supervisor-state.json");
    if !source.try_exists()? {
        return Ok(());
    }
    let _lock = lock(&source)?;
    let mut state = State::read_existing(&source)?;
    state.owned_process = None;
    state.invocation = None;
    state.capacity_observation = None;
    if state.phase == "running" {
        state.phase = "uncertain".into();
    }
    crate::host_lifecycle::validate_host_path(
        &path
            .parent()
            .ok_or("state parent missing")?
            .canonicalize()?,
    )?;
    state.save(&path)?;
    fs::remove_file(source)?;
    Ok(())
}

pub(crate) async fn run(root: &Path, name: &str, record: &Value) -> Result<(), Error> {
    let host = Host::new(root, name, record)?;
    host.verify()?;
    let config: Config = serde_json::from_value(record["coord_supervisor_config"].clone())?;
    config.validate()?;
    let path = state_path(root, name);
    let _lock = lock(&path)?;
    let state = State::load_for_start(&path, record["confirm_fresh_identity"] == true)?;
    let native = crate::native_config::read(&host_platform::config_path())?;
    let mut supervisor = Supervisor {
        config,
        state,
        state_path: path,
        client: Client {
            socket: Some(host_platform::agent_proxy_dir(name).join("proxy.sock")),
            token_file: native.data_dir().join("agent_token"),
            home: None,
        },
        harness_args: record["harness_args"]
            .as_array()
            .ok_or("host harness arguments are missing")?
            .iter()
            .map(|a| {
                a.as_str()
                    .map(OsString::from)
                    .ok_or("invalid host harness argument")
            })
            .collect::<Result<_, _>>()?,
        initial_preflight_complete: false,
        host: Some(std::sync::Arc::new(host)),
    };
    recover_supervisor(&mut supervisor).await?;
    // Confirmation belongs to the first checkpoint creation. A later killed
    // dispatcher must not recreate a lost established checkpoint as fresh.
    crate::host_lifecycle::update_launch(
        name,
        text(record, "launch_id")?,
        &serde_json::Map::from_iter([("confirm_fresh_identity".into(), json!(false))]),
    )?;
    if supervisor.state.harness != supervisor.config.harness {
        supervisor.state.harness = supervisor.config.harness.clone();
        supervisor.state.thread_id = None;
    }
    super::run_supervisor(&mut supervisor, false).await
}

/// Existing host launch owner, replacing the guest PID-1 restart boundary for
/// this dispatcher. It owns no Work queue; every replacement reuses one locked
/// checkpoint and first cleans the interrupted guest invocation.
pub(crate) async fn guard(root: &Path, name: &str, record: &Value) -> Result<i32, Error> {
    use tokio::io::AsyncWriteExt;
    let launch = text(record, "launch_id")?;
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    let mut failures = 0;
    let mut restarts = 0;
    loop {
        let current = crate::guest_commands::read_state(
            &root.join("agents").join(name).join("current-launch.json"),
        )?
        .ok_or("host supervisor launch disappeared")?;
        if current["launch_id"] != launch || current["state"] == "stopping" {
            return Ok(0);
        }
        let mut command = tokio::process::Command::new(root.join("bin/safeyolo"));
        command
            .arg("--instance-dir")
            .arg(root)
            .args(["agent", "coord-dispatch", name, launch])
            .stdin(std::process::Stdio::piped())
            .kill_on_drop(true);
        let started = tokio::time::Instant::now();
        let mut child = command.spawn()?;
        let pid = i64::from(child.id().ok_or("dispatcher has no PID")?);
        let dispatcher = Owned {
            pid: i32::try_from(pid)?,
            token: crate::host_lifecycle::process_token(pid)
                .ok_or("dispatcher identity unavailable")?,
            descendants: BTreeMap::new(),
        };
        crate::host_lifecycle::update_launch(
            name,
            launch,
            &serde_json::Map::from_iter([
                ("dispatcher_pid".into(), json!(pid)),
                ("dispatcher_token".into(), json!(&dispatcher.token)),
                ("state".into(), json!("running")),
                ("restart_count".into(), json!(restarts)),
            ]),
        )?;
        // Child cannot read a stale identity or spawn before the host retains
        // its exact PID/birth identity. The pipe carries no credential.
        child
            .stdin
            .take()
            .ok_or("dispatcher gate is missing")?
            .write_all(b"go\n")
            .await?;
        if restarts == 0 {
            crate::host_lifecycle::run_hook(name, record, "post_launch").await;
        }
        let stopped = tokio::select! {
            result = child.wait() => { result?; false },
            _ = terminate.recv() => true,
            _ = interrupt.recv() => true,
            _ = hangup.recv() => true,
        };
        if stopped {
            crate::host_lifecycle::update_launch(
                name,
                launch,
                &serde_json::Map::from_iter([("state".into(), json!("stopping"))]),
            )?;
            signal_host_process(&dispatcher, libc::SIGTERM)?;
            tokio::time::timeout(Duration::from_secs(30), child.wait()).await??;
        }
        let current = crate::guest_commands::read_state(
            &root.join("agents").join(name).join("current-launch.json"),
        )?
        .ok_or("host supervisor launch disappeared")?;
        if stopped || current["state"] == "stopping" {
            // A killed dispatcher may leave guest tools alive. The same
            // protected launch owner must recover them before reporting stop.
            let host = Host::new(root, name, &current)?;
            let path = state_path(root, name);
            let _lock = lock(&path)?;
            let mut state =
                State::load_for_start(&path, current["confirm_fresh_identity"] == true)?;
            host.stop_invocation(&state).await?;
            finish_host_recovery(&mut state, &path)?;
            crate::host_lifecycle::update_launch(
                name,
                launch,
                &serde_json::Map::from_iter([("state".into(), json!("stopped"))]),
            )?;
            return Ok(0);
        }
        failures = if started.elapsed() >= Duration::from_secs(60) {
            0
        } else {
            failures + 1
        };
        if failures >= 5 {
            return Err("host dispatcher repeatedly exited; checkpoint retained; inspect agent diagnostics before restarting".into());
        }
        restarts += 1;
        crate::host_lifecycle::update_launch(
            name,
            launch,
            &serde_json::Map::from_iter([("state".into(), json!("restarting"))]),
        )?;
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(250 * (1 << failures.min(5)))) => {},
            _ = terminate.recv() => { stop(name, &current).await?; return Ok(0); },
            _ = interrupt.recv() => { stop(name, &current).await?; return Ok(0); },
            _ = hangup.recv() => { stop(name, &current).await?; return Ok(0); },
        }
    }
}

pub(crate) async fn dispatch(root: &Path, name: &str, launch: &str) -> Result<(), Error> {
    use tokio::io::AsyncReadExt;
    let mut gate = [0; 3];
    tokio::io::stdin().read_exact(&mut gate).await?;
    if &gate != b"go\n" {
        return Err("host dispatcher gate is invalid".into());
    }
    let record = crate::guest_commands::read_state(
        &root.join("agents").join(name).join("current-launch.json"),
    )?
    .ok_or("host dispatcher launch is missing")?;
    if record["launch_id"] != launch || !host_platform::valid_agent_name(name) {
        return Err("host dispatcher launch changed".into());
    }
    run(root, name, &record).await
}

pub(crate) async fn stop(name: &str, record: &Value) -> Result<(), Error> {
    let root = host_platform::config_dir();
    let launch = text(record, "launch_id")?;
    crate::host_lifecycle::update_launch(
        name,
        launch,
        &serde_json::Map::from_iter([("state".into(), json!("stopping"))]),
    )?;
    for (pid, token) in [
        ("runner_pid", "runner_token"),
        ("dispatcher_pid", "dispatcher_token"),
    ] {
        if crate::host_lifecycle::process_matches(record, pid, token)
            && let Some(pid) = record[pid].as_i64()
            && pid != i64::from(std::process::id())
        {
            signal_host_process(
                &Owned {
                    pid: i32::try_from(pid)?,
                    token: text(record, token)?.into(),
                    descendants: BTreeMap::new(),
                },
                libc::SIGTERM,
            )?;
        }
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while [
        ("runner_pid", "runner_token"),
        ("dispatcher_pid", "dispatcher_token"),
    ]
    .iter()
    .any(|(pid, token)| {
        record[*pid].as_u64() != Some(u64::from(std::process::id()))
            && crate::host_lifecycle::process_matches(record, pid, token)
    }) {
        if tokio::time::Instant::now() >= deadline {
            return Err(
                "host supervisor stop is unverified; inspect its retained checkpoint".into(),
            );
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let path = state_path(&root, name);
    let _lock = lock(&path)?;
    if path.try_exists()? {
        let mut state = State::read_existing(&path)?;
        Host::new(&root, name, record)?
            .stop_invocation(&state)
            .await?;
        finish_host_recovery(&mut state, &path)?;
    }
    crate::host_lifecycle::update_launch(
        name,
        launch,
        &serde_json::Map::from_iter([("state".into(), json!("stopped"))]),
    )
}

impl SupervisorHost for Host {
    fn verify(&self) -> Result<(), Error> {
        Host::verify(self)
    }
    fn generation(&self) -> &str {
        Host::generation(self)
    }
    fn preflight<'a>(
        &'a self,
        args: &'a [OsString],
    ) -> futures_util::future::BoxFuture<'a, Result<(), Error>> {
        Box::pin(Host::preflight(self, args))
    }
    fn client_trace(&self, id: &str, client: &str) -> crate::client_observations::Trace {
        Host::client_trace(self, id, client)
    }
    fn spawn<'a>(
        &'a self,
        state: &'a mut State,
        path: &'a Path,
        args: &'a [OsString],
        resuming: bool,
    ) -> futures_util::future::BoxFuture<'a, Result<tokio::process::Child, Error>> {
        Box::pin(Host::spawn(self, state, path, args, resuming))
    }
    fn stop_invocation<'a>(
        &'a self,
        state: &'a State,
    ) -> futures_util::future::BoxFuture<'a, Result<(), Error>> {
        Box::pin(Host::stop_invocation(self, state))
    }
    fn record(
        &self,
        room: String,
        report: Report,
        blocker: Option<BlockingInvocation>,
    ) -> futures_util::future::BoxFuture<'_, ()> {
        Box::pin(Host::record(self, room, report, blocker))
    }
}
