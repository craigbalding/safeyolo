//! Installed Command Centre agent state and fixed lifecycle operations.

use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    io::Write,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::OsStrExt,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

use serde_json::{Value, json};

use crate::{Error, host_agents::Agent};

mod rename;
pub(crate) mod scheduled;
pub mod service_process;
pub(crate) use rename::rename;

/// Proxy lifecycle decisions use the activated policy. Explicit offline host
/// commands use saved configuration. Neither mode falls back to the other.
#[derive(Clone, Copy)]
pub(crate) enum PolicySource<'a> {
    Saved,
    Active(&'a crate::RuntimeState),
}

impl PolicySource<'_> {
    pub(crate) fn policy(self) -> Result<std::sync::Arc<crate::policy::Policy>, Error> {
        match self {
            Self::Active(state) => crate::active_policy(state),
            Self::Saved => Ok(std::sync::Arc::new(
                crate::policy::Policy::from_native_path(&crate::host_agents::policy_path()?)?,
            )),
        }
    }

    fn agents(self) -> Result<Vec<Agent>, Error> {
        match self {
            Self::Saved => crate::host_agents::list(),
            Self::Active(_) => self.policy()?.configured_agents(),
        }
    }

    pub(crate) fn validate_script(self, path: &std::path::Path) -> Result<(), Error> {
        if !path.is_file() || path.metadata()?.permissions().mode() & 0o111 == 0 {
            return Err("Host launcher is missing or not executable".into());
        }
        self.validate_path(path)
    }

    fn validate_path(self, path: &std::path::Path) -> Result<(), Error> {
        validate_host_path_with_agents(path, &self.agents()?)
    }

    fn agent(self, selected: &Agent) -> Result<Agent, Error> {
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

fn tmux_command() -> tokio::process::Command {
    tokio::process::Command::new(crate::host_platform::config_dir().join("bin/tmux"))
}

static LISTENER_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn agent_dir(name: &str) -> PathBuf {
    crate::host_platform::config_dir().join("agents").join(name)
}

fn launch_path(name: &str) -> PathBuf {
    agent_dir(name).join("current-launch.json")
}

fn supervisor_path(name: &str) -> PathBuf {
    agent_dir(name).join("home/.safeyolo-command-supervisor.json")
}

pub struct SetupLock {
    // Closing the last descriptor releases flock. An inherited descriptor
    // shares its lock with the workflow parent, so this process must not
    // explicitly unlock that parent's all-role setup barrier.
    _file: File,
}

impl SetupLock {
    pub(crate) async fn acquire_in_async(directory: &std::path::Path) -> Result<Self, Error> {
        let file = Self::open_in(directory)?;
        loop {
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                rename::check_pending(directory)?;
                return Ok(Self { _file: file });
            }
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::WouldBlock {
                return Err(error.into());
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    pub fn acquire_in(
        directory: &std::path::Path,
        deadline: Option<std::time::Instant>,
    ) -> Result<Self, Error> {
        let file = Self::open_in(directory)?;
        lock_until(&file, deadline)?;
        rename::check_pending(directory)?;
        Ok(Self { _file: file })
    }

    pub(crate) fn inherit_in(directory: &std::path::Path, descriptor: i32) -> Result<Self, Error> {
        let expected = Self::open_in(directory)?;
        // Keep inherited workflow locks out of proxy, terminal and guest
        // children. Only the short-lived native lifecycle call shares them.
        let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFD) };
        if flags < 0
            || unsafe { libc::fcntl(descriptor, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        let duplicate = unsafe { libc::fcntl(descriptor, libc::F_DUPFD_CLOEXEC, 3) };
        if duplicate < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let file = unsafe { File::from_raw_fd(duplicate) };
        let actual = file.metadata()?;
        let expected = expected.metadata()?;
        if (actual.dev(), actual.ino()) != (expected.dev(), expected.ino()) {
            return Err("inherited setup lock does not belong to the selected agent".into());
        }
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        rename::check_pending(directory)?;
        Ok(Self { _file: file })
    }

    fn open_in(directory: &std::path::Path) -> Result<File, Error> {
        rename::check_pending(directory)?;
        Self::open_directory(directory)
    }

    fn acquire_for_rename(directory: &std::path::Path) -> Result<Self, Error> {
        let file = Self::open_directory(directory)?;
        lock_until(&file, None)?;
        Ok(Self { _file: file })
    }

    fn open_directory(directory: &std::path::Path) -> Result<File, Error> {
        // Agent home is writable by the guest UID. Keeping this host lock
        // there lets the guest unlink it and make concurrent host callers
        // lock different inodes while the first sandbox is still starting.
        // Set permissions at creation, before checking the directory. A
        // cooperative umask must not make our own new state unsafe. Never
        // repair existing state implicitly: the checks below still refuse it.
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(directory)?;
        let opened = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(directory)?;
        let metadata = opened.metadata()?;
        if !metadata.file_type().is_dir()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.permissions().mode() & 0o022 != 0
        {
            return Err(format!(
                "unsafe host state directory {} (owner UID {}, mode {:04o}); expected your UID {} and no group/other write permission. Inspect ownership and permissions on this path before retrying; existing state was preserved",
                directory.display(), metadata.uid(), metadata.permissions().mode() & 0o7777,
                unsafe { libc::geteuid() }
            ).into());
        }
        let name = std::ffi::CString::new("host-setup.lock")?;
        let descriptor = unsafe {
            libc::openat(
                opened.as_raw_fd(),
                name.as_ptr(),
                libc::O_CREAT | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if descriptor < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let file = unsafe { File::from_raw_fd(descriptor) };
        let metadata = file.metadata()?;
        if !metadata.file_type().is_file()
            || metadata.nlink() != 1
            || metadata.uid() != unsafe { libc::geteuid() }
        {
            return Err("unsafe host setup lock".into());
        }
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }
}

struct LaunchLock(File);

impl LaunchLock {
    fn acquire(name: &str) -> Result<Self, Error> {
        Self::acquire_in(&agent_dir(name), None)
    }

    fn acquire_in(
        directory: &std::path::Path,
        deadline: Option<std::time::Instant>,
    ) -> Result<Self, Error> {
        let path = directory.join("current-launch.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .truncate(false)
            .open(path)?;
        lock_until(&file, deadline)?;
        Ok(Self(file))
    }
}

fn lock_until(file: &File, deadline: Option<std::time::Instant>) -> Result<(), Error> {
    loop {
        let flags = libc::LOCK_EX | if deadline.is_some() { libc::LOCK_NB } else { 0 };
        if unsafe { libc::flock(file.as_raw_fd(), flags) } == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::WouldBlock {
            return Err(error.into());
        }
        if deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
            return Err("host recovery deadline expired while acquiring the agent lock; guest completion is unverified".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Use the existing PID-1 supervisor through the shared home, independent of
/// SSH, host transport liveness, the Admin API and a coding-agent model.
pub(crate) fn recover_guest_probe(
    root: &std::path::Path,
    name: &str,
    timeout: std::time::Duration,
) -> Result<Value, Error> {
    recover_guest_probe_authorized(root, name, timeout, None, &|| Ok(()))
}

pub(crate) fn recover_guest_probe_authorized(
    root: &std::path::Path,
    name: &str,
    timeout: std::time::Duration,
    setup_lock: Option<SetupLock>,
    check: &dyn Fn() -> Result<(), Error>,
) -> Result<Value, Error> {
    if !crate::host_platform::valid_agent_name(name) || timeout.is_zero() {
        return Err("recovery needs a valid agent name and positive deadline".into());
    }
    let deadline = std::time::Instant::now() + timeout;
    let directory = root.join("agents").join(name);
    let home = directory.join("home");
    let share = directory.join("config-share");
    if !home.is_dir() || !share.join("safeyolo-guest").is_file() {
        return Err("required guest helper/home is missing; stage the installed guest assets and boot this agent first".into());
    }
    let _setup = match setup_lock {
        Some(lock) => lock,
        None => SetupLock::acquire_in(&directory, Some(deadline))?,
    };
    let _launch = LaunchLock::acquire_in(&directory, Some(deadline))?;
    let launch_path = directory.join("current-launch.json");
    let launch = crate::guest_commands::read_state(&launch_path)?;
    if let Some(launch) = &launch
        && matches!(
            launch["state"].as_str(),
            Some("starting" | "launching" | "stopping" | "finishing")
        )
    {
        return Err("a launcher is active or transitioning; its state was left intact".into());
    }
    let context = crate::guest_commands::read_state(&share.join("host-launch-context.json"))?
        .ok_or("host launch context is missing")?;
    let generation = context["generation"]
        .as_str()
        .filter(|generation| !generation.is_empty())
        .ok_or("current-run generation is missing")?;
    let state_path = home.join(".safeyolo-command-supervisor.json");
    let previous = crate::guest_commands::read_state(&state_path)?;
    if previous
        .as_ref()
        .is_some_and(|state| state["generation"] != generation)
    {
        return Err("command supervisor belongs to another run; its state was left intact".into());
    }
    if let Some(launch) = &launch {
        let agent_id = context["agent_id"]
            .as_str()
            .filter(|id| !id.is_empty())
            .ok_or("host launch agent identity is missing")?;
        if launch["name"] != name || launch["agent_id"] != agent_id {
            return Err("host launch belongs to another agent; its state was left intact".into());
        }
        if launch["launcher"]["kind"] == "supervisor" {
            validate_supervisor_observation(
                name,
                agent_id,
                launch,
                &context["generation"],
                previous
                    .as_ref()
                    .ok_or("recorded harness supervision is missing")?,
            )?;
        }
    }
    let id = uuid::Uuid::new_v4().simple().to_string();
    let command = format!("exec {} probe {}", crate::guest_commands::HELPER, id);
    check()?;
    crate::guest_commands::publish(&home, &share, name, &command, &id, generation)?;
    let result: Result<Value, Error> = (|| {
        loop {
            let state = crate::guest_commands::read_state(&state_path)?
                .ok_or("supervisor ownership disappeared; completion is unverified")?;
            if state["supervision_id"] != id
                || state["command"] != command
                || state["generation"] != generation
            {
                return Err(
                    "supervisor ownership changed; replacement state was left intact".into(),
                );
            }
            if matches!(
                state["state"].as_str(),
                Some("stopped" | "failed" | "exited")
            ) {
                if !state["command_pid"].is_null() || !state["command_start_token"].is_null() {
                    return Err(
                        "guest command identity remains occupied; completion is unverified".into(),
                    );
                }
                let result: Value =
                    serde_json::from_str(state["last_stderr"].as_str().unwrap_or("")).map_err(
                        |error| format!("guest did not record a complete probe result: {error}"),
                    )?;
                if result["probe_id"] != id
                    || state["last_stderr_truncated"] == true
                    || state["last_exit_code"] != 0
                {
                    return Err("guest probe result or exit status is incomplete; inspect the command supervisor state".into());
                }
                return Ok(
                    json!({"generation":generation,"supervision_id":id,"result":result,"state":state}),
                );
            }
            if std::time::Instant::now() >= deadline {
                return Err("host recovery deadline expired; guest completion is unverified; inspect the command supervisor state".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    })();
    // A fence prevents replay but does not claim termination. Never alter a
    // replacement command or signal a host PID copied from guest-writable state.
    if let Some(current) = crate::guest_commands::read_state(&state_path)?
        && current["supervision_id"] == id
        && current["generation"] == generation
        && current["command"] == command
    {
        crate::guest_commands::request_stop(&home, &share, &id)?;
    }
    let result = result?;
    // The probe borrowed an idle supervisor slot. Return the prior terminal
    // observation, not its command: publishing that command would replay it.
    // Keep a failed/uncertain probe visible instead of fabricating harness exit.
    check()?;
    if crate::guest_commands::read_state(&share.join("host-launch-context.json"))? != Some(context)
        || crate::guest_commands::read_state(&launch_path)? != launch
    {
        return Err("agent run or launch changed during the probe; its state was preserved".into());
    }
    let current = crate::guest_commands::read_state(&state_path)?
        .ok_or("probe supervision disappeared; completion is unverified")?;
    if current != result["state"] {
        return Err("probe supervision changed; replacement state was left intact".into());
    }
    if let Some(previous) = previous {
        crate::guest_commands::write_json(&state_path, &previous)?;
    }
    Ok(result)
}

impl Drop for LaunchLock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn write_json(path: &std::path::Path, value: &Value) -> Result<(), Error> {
    let parent = path.parent().ok_or("state has no parent")?;
    std::fs::create_dir_all(parent)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer(&mut temporary, value)?;
    temporary.write_all(b"\n")?;
    temporary.as_file().sync_all()?;
    temporary.persist(path)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub(super) fn update_launch(
    name: &str,
    launch_id: &str,
    changes: &serde_json::Map<String, Value>,
) -> Result<(), Error> {
    let _lock = LaunchLock::acquire(name)?;
    let path = launch_path(name);
    let mut record = read_json(&path)?.ok_or("No matching coding-agent launch")?;
    if record.get("launch_id").and_then(Value::as_str) != Some(launch_id) {
        return Err("The coding-agent launch changed; refusing to update another run".into());
    }
    if matches!(
        record.get("state").and_then(Value::as_str),
        Some("stopping" | "stopped")
    ) && changes
        .get("state")
        .and_then(Value::as_str)
        .is_some_and(|state| !matches!(state, "finishing" | "exited" | "stopped"))
    {
        return Err("The coding-agent launch is stopping".into());
    }
    let fields = record
        .as_object_mut()
        .ok_or("invalid coding-agent launch record")?;
    fields.extend(changes.clone());
    fields.insert(
        "updated_at".into(),
        time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)?
            .into(),
    );
    write_json(&path, &record)
}

/// Native terminal entrypoint used by the shipped host launchers. The stable
/// launch ID and host-owned record fence the guest command to one run.
pub(crate) async fn run_entrypoint(name: &str, launch_id: &str) -> Result<i32, Error> {
    if !crate::host_platform::valid_agent_name(name) || !launch_id.starts_with("launch-") {
        return Err("invalid host agent entrypoint".into());
    }
    let result = run_entrypoint_inner(name, launch_id).await;
    if let Err(error) = &result
        && read_json(&launch_path(name))
            .ok()
            .flatten()
            .is_some_and(|record| {
                record["runner_pid"].as_u64() == Some(u64::from(std::process::id()))
                    && process_matches(&record, "runner_pid", "runner_token")
            })
    {
        let _ = update_launch(
            name,
            launch_id,
            &serde_json::Map::from_iter([
                ("state".to_owned(), "failed".into()),
                ("error".to_owned(), error.to_string().into()),
            ]),
        );
    }
    result
}

async fn run_entrypoint_inner(name: &str, launch_id: &str) -> Result<i32, Error> {
    // Claim the launch in the same lock as the state check. A second
    // entrypoint must neither spawn a second command nor rewrite its result.
    let record = {
        let _lock = LaunchLock::acquire(name)?;
        let mut record = read_json(&launch_path(name))?.ok_or("No matching coding-agent launch")?;
        if record["launch_id"] != launch_id
            || !matches!(record["state"].as_str(), Some("starting" | "unknown"))
        {
            return Err("No matching unclaimed coding-agent launch is ready".into());
        }
        record["state"] = "launching".into();
        record["runner_pid"] = std::process::id().into();
        record["runner_token"] = process_token(i64::from(std::process::id())).into();
        write_json(&launch_path(name), &record)?;
        record
    };
    let command = record
        .get("command")
        .and_then(Value::as_str)
        .ok_or("agent launch command is missing")?
        .to_owned();
    let mut changes = serde_json::Map::new();
    if let Ok(pane) = std::env::var("TMUX_PANE") {
        let output = tmux_command()
            .arg("-S")
            .arg(crate::host_platform::config_dir().join("data/tmux.sock"))
            .args(["display-message", "-p", "-t", &pane, "#{socket_path}"])
            .output()
            .await?;
        if !output.status.success() {
            return Err("Could not identify agent tmux socket".into());
        }
        let socket = String::from_utf8(output.stdout)?.trim().to_owned();
        let status = tmux_command()
            .arg("-S")
            .arg(&socket)
            .args([
                "set-option",
                "-p",
                "-t",
                &pane,
                "@safeyolo_launch_id",
                launch_id,
            ])
            .status()
            .await?;
        if !status.success() {
            return Err("Could not identify agent tmux pane".into());
        }
        changes.insert("pane_id".into(), pane.into());
        changes.insert("tmux_socket".into(), socket.into());
    }
    update_launch(name, launch_id, &changes)?;
    if !crate::host_platform::guest_exec_available(name).await {
        update_launch(
            name,
            launch_id,
            &serde_json::Map::from_iter([
                ("state".to_owned(), "failed".into()),
                ("error".to_owned(), "The sandbox is not ready".into()),
            ]),
        )?;
        return Err("The sandbox is not ready".into());
    }
    if !run_hook(name, &record, "pre_launch").await {
        return Err("pre-launch hook failed; the coding-agent command was not started".into());
    }
    if record["supervisor_origin"] == "host" {
        let result = crate::coord_supervisor::host::guard(
            &crate::host_platform::config_dir(),
            name,
            &record,
        )
        .await;
        run_hook(name, &record, "on_exit").await;
        return result;
    }
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    let mut child = crate::host_platform::spawn_guest_command(name, &command, true).await?;
    let child_pid = i64::from(child.id().ok_or("guest transport has no PID")?);
    let child_token = process_token(child_pid);
    if let Err(error) = update_launch(
        name,
        launch_id,
        &serde_json::Map::from_iter([
            // Spawning the transport precedes guest command observation.
            // Keep this launch reusable without claiming the command is live.
            ("state".to_owned(), "launching".into()),
            ("pid".to_owned(), child_pid.into()),
            ("process_token".to_owned(), child_token.clone().into()),
        ]),
    ) {
        let _ = child.kill().await;
        return Err(error);
    }
    run_hook(name, &record, "post_launch").await;
    // Remain alive to record actual completion and run the exit hook when a
    // caller closes or interrupts its terminal. The transport owns delivery
    // of these signals to the guest command.
    let status = loop {
        let signal = tokio::select! {
            result = child.wait() => break result?,
            _ = interrupt.recv() => libc::SIGINT,
            _ = terminate.recv() => libc::SIGTERM,
            _ = hangup.recv() => libc::SIGHUP,
        };
        if let Some(token) = &child_token
            && process_token(child_pid).as_deref() == Some(token.as_str())
        {
            unsafe {
                libc::kill(child_pid as i32, signal);
            }
        }
    };
    use std::os::unix::process::ExitStatusExt;
    let code = status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1));
    update_launch(
        name,
        launch_id,
        &serde_json::Map::from_iter([
            ("state".to_owned(), "finishing".into()),
            ("exit_code".to_owned(), code.into()),
            ("exit_reason".to_owned(), "command exited".into()),
        ]),
    )?;
    if let Some(record) = read_json(&launch_path(name))? {
        run_hook(name, &record, "on_exit").await;
    }
    update_launch(
        name,
        launch_id,
        &serde_json::Map::from_iter([("state".to_owned(), "exited".into())]),
    )?;
    Ok(code)
}

pub(super) async fn run_hook(name: &str, record: &Value, action: &str) -> bool {
    let Some(script) = record.pointer("/launcher/script").and_then(Value::as_str) else {
        return true;
    };
    let mut exit_code = 1;
    let result = async {
        let path = std::path::Path::new(script).canonicalize()?;
        validate_host_script(&path)?;
        let status = script_command(&path, action, record).status().await?;
        exit_code = status.code().unwrap_or(1);
        if !status.success() {
            return Err(format!("{action} hook failed: {status}").into());
        }
        Ok::<(), Error>(())
    }
    .await;
    if let Err(error) = result {
        let current = read_json(&launch_path(name))
            .ok()
            .flatten()
            .unwrap_or_else(|| record.clone());
        let mut errors = current
            .get("hook_errors")
            .cloned()
            .unwrap_or_else(|| json!([]));
        if let Some(errors) = errors.as_array_mut() {
            errors.push(json!({"hook":action,"detail":error.to_string(),"exit_code":exit_code}));
        }
        if let Some(id) = record["launch_id"].as_str() {
            let _ = update_launch(
                name,
                id,
                &serde_json::Map::from_iter([("hook_errors".into(), errors)]),
            );
        }
        return false;
    }
    true
}

/// A recorded live pane must still carry this launch's identity. Never select
/// a new launcher or create a replacement from an attach command.
pub(crate) async fn attach(agent: &Agent) -> Result<i32, Error> {
    let record = read_json(&launch_path(&agent.name))?
        .ok_or("no recorded coding-agent terminal; use agent start")?;
    if record["agent_id"] != agent.id {
        return Err("terminal belongs to another agent".into());
    }
    if !matches!(
        record["state"].as_str(),
        Some("starting" | "launching" | "running" | "unknown")
    ) {
        return Err("coding-agent terminal is absent; attach did not launch an agent".into());
    }
    match record.pointer("/launcher/kind").and_then(Value::as_str) {
        Some("tmux-window" | "tmux-pane") => attach_pane(&record).await,
        Some("script" | "manager") => {
            let path = std::path::Path::new(
                record
                    .pointer("/launcher/script")
                    .and_then(Value::as_str)
                    .ok_or("launcher path missing")?,
            )
            .canonicalize()?;
            validate_host_script(&path)?;
            Ok(script_command(&path, "attach", &record)
                .status()
                .await?
                .code()
                .unwrap_or(1))
        }
        _ => Err("this launch has no attachable host terminal; use agent shell".into()),
    }
}

async fn terminal_live(record: &Value) -> bool {
    let Some(socket) = record["tmux_socket"].as_str() else {
        return false;
    };
    let Some(pane) = record["pane_id"].as_str() else {
        return false;
    };
    let Some(id) = record["launch_id"].as_str() else {
        return false;
    };
    let output = tmux_command()
        .args([
            "-S",
            socket,
            "display-message",
            "-p",
            "-t",
            pane,
            "#{@safeyolo_launch_id}:#{pane_dead}",
        ])
        .output()
        .await;
    output.is_ok_and(|output| {
        output.status.success()
            && String::from_utf8_lossy(&output.stdout).trim() == format!("{id}:0")
    })
}

async fn attach_pane(record: &Value) -> Result<i32, Error> {
    let socket = record["tmux_socket"]
        .as_str()
        .ok_or("recorded tmux socket is absent")?;
    let pane = record["pane_id"]
        .as_str()
        .ok_or("recorded tmux pane is absent")?;
    let id = record["launch_id"]
        .as_str()
        .ok_or("recorded launch ID is absent")?;
    let observed = tmux_command()
        .args([
            "-S",
            socket,
            "show-options",
            "-pqv",
            "-t",
            pane,
            "@safeyolo_launch_id",
        ])
        .output()
        .await?;
    if !observed.status.success() || String::from_utf8(observed.stdout)?.trim() != id {
        return Err("recorded terminal is absent or belongs to another launch; attach did not launch an agent".into());
    }
    let dead = tmux_command()
        .args([
            "-S",
            socket,
            "display-message",
            "-p",
            "-t",
            pane,
            "#{pane_dead}",
        ])
        .output()
        .await?;
    if !dead.status.success() || String::from_utf8(dead.stdout)?.trim() != "0" {
        return Err("recorded terminal has exited; attach did not launch an agent".into());
    }
    let name = record["name"]
        .as_str()
        .ok_or("recorded agent name is absent")?;
    if let Err(error) = name_terminal(socket, pane, name, true).await {
        eprintln!("Agent {name}: terminal title was not updated: {error}. Continuing attachment.");
    }
    let current = std::env::var("TMUX").unwrap_or_default();
    let own_socket = current
        .rsplit_once(',')
        .and_then(|(value, _)| value.rsplit_once(','))
        .map(|(socket, _)| socket);
    if let Some(invoking_socket) = own_socket.filter(|current| *current != socket)
        && let Ok(invoking_pane) = std::env::var("TMUX_PANE")
        && let Err(error) = name_terminal(invoking_socket, &invoking_pane, name, false).await
    {
        eprintln!(
            "Agent {name}: invoking window title was not updated: {error}. Continuing attachment."
        );
    }
    let mut command = tmux_command();
    command.args(["-S", socket]);
    if own_socket == Some(socket) {
        command.args(["switch-client", "-t", pane]);
    } else {
        command
            .env_remove("TMUX")
            .args(["attach-session", "-t", pane]);
    }
    Ok(command.status().await?.code().unwrap_or(1))
}

/// Pin names only in windows we created or that tmux still names
/// automatically. A manual rename belongs to the operator, including after a
/// prior SafeYolo attachment. OSC title changes cannot then erase agent names.
async fn name_terminal(socket: &str, pane: &str, name: &str, managed: bool) -> Result<(), Error> {
    let output = tmux_command()
        .args([
            "-S",
            socket,
            "display-message",
            "-p",
            "-t",
            pane,
            "#{window_name}\n#{automatic-rename}\n#{@safeyolo_window_name}",
        ])
        .output()
        .await?;
    if !output.status.success() {
        return Err("could not inspect the selected tmux window identity".into());
    }
    let text = String::from_utf8(output.stdout)?;
    let mut lines = text.lines();
    let current = lines.next().unwrap_or("");
    let automatic = lines.next().unwrap_or("");
    let previous = lines.next().unwrap_or("");
    let rename = automatic == "1"
        || automatic == "on"
        || !previous.is_empty() && previous == current
        || managed && previous.is_empty() && current == name;
    let mut commands = Vec::<Vec<&str>>::new();
    if rename {
        commands.extend([
            vec!["rename-window", "-t", pane, name],
            vec![
                "set-option",
                "-w",
                "-t",
                pane,
                "@safeyolo_window_name",
                name,
            ],
            vec!["set-option", "-w", "-t", pane, "automatic-rename", "off"],
            vec!["set-option", "-w", "-t", pane, "allow-rename", "off"],
        ]);
    }
    if managed {
        commands.push(vec![
            "set-option",
            "-p",
            "-t",
            pane,
            "@safeyolo_agent_name",
            name,
        ]);
        commands.push(vec!["select-pane", "-t", pane, "-T", name]);
    }
    for arguments in commands {
        if !tmux_command()
            .args(["-S", socket])
            .args(arguments)
            .status()
            .await?
            .success()
        {
            return Err("could not retain the agent name in its tmux terminal".into());
        }
    }
    Ok(())
}

pub async fn persistent_shell(
    agent: &Agent,
    command: &str,
    session_prefix: &str,
) -> Result<i32, Error> {
    if !crate::host_platform::guest_exec_available(&agent.name).await {
        return Err("sandbox exec control is unavailable; run agent diagnostics".into());
    }
    let root = crate::host_platform::config_dir();
    let session = format!(
        "{session_prefix}-{}-{}",
        std::fs::read_to_string(root.join("data/instance_id"))?.trim(),
        agent.id
    );
    {
        let path = root.join("data/tmux-launch.lock");
        let _lock =
            tokio::task::spawn_blocking(move || crate::host_platform::lock_host_state(&path))
                .await??;
        let existing = tmux_command()
            .arg("-S")
            .arg(root.join("data/tmux.sock"))
            .args(["has-session", "-t", &format!("={session}")])
            .output()
            .await?;
        if !existing.status.success() {
            let args = vec![
                "--config".to_owned(),
                crate::host_platform::config_path()
                    .to_string_lossy()
                    .into_owned(),
                "agent".to_owned(),
                "shell".to_owned(),
                "--".to_owned(),
                agent.name.clone(),
                "-c".to_owned(),
                command.to_owned(),
            ];
            let result = tmux_session_with_current_env(
                &session,
                "sandbox-shell",
                &root.join("bin/safeyolo"),
                &args,
            )
            .await?;
            if !result.status.success() {
                return Err(format!(
                    "could not open independent shell: {}",
                    String::from_utf8_lossy(&result.stderr)
                )
                .into());
            }
        }
    }
    Ok(tmux_command()
        .arg("-S")
        .arg(root.join("data/tmux.sock"))
        .env_remove("TMUX")
        .args(["attach-session", "-t", &format!("={session}")])
        .status()
        .await?
        .code()
        .unwrap_or(1))
}

fn valid_tmux_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    matches!(bytes.next(), Some(b'A'..=b'Z' | b'a'..=b'z' | b'_'))
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

async fn tmux_session_with_current_env(
    session: &str,
    name: &str,
    binary: &std::path::Path,
    arguments: &[String],
) -> Result<std::process::Output, Error> {
    // tmux only imports its configured update-environment names from a client
    // when creating a session. Transfer current names and mask values left
    // in a pre-existing server, without putting any values in command argv.
    let socket = crate::host_platform::config_dir().join("data/tmux.sock");
    let option = tmux_command()
        .arg("-S")
        .arg(&socket)
        .args(["show-options", "-gqv", "update-environment"])
        .output()
        .await?;
    let previous = if option.status.success() {
        let global = tmux_command()
            .arg("-S")
            .arg(&socket)
            .args(["show-environment", "-g"])
            .output()
            .await?;
        if !global.status.success() {
            return Err("Could not inspect tmux server environment".into());
        }
        let mut names = BTreeSet::new();
        for (name, _) in std::env::vars_os() {
            if let Some(name) = name.to_str().filter(|name| valid_tmux_env_name(name)) {
                names.insert(name.to_owned());
            }
        }
        for line in global.stdout.split(|byte| *byte == b'\n') {
            let line = line.strip_prefix(b"-").unwrap_or(line);
            let name = line.split(|byte| *byte == b'=').next().unwrap_or_default();
            if let Ok(name) = std::str::from_utf8(name)
                && valid_tmux_env_name(name)
            {
                names.insert(name.to_owned());
            }
        }
        let previous = String::from_utf8(option.stdout)?.trim_end().to_owned();
        let names = names.into_iter().collect::<Vec<_>>().join(" ");
        let set = tmux_command()
            .arg("-S")
            .arg(&socket)
            .args(["set-option", "-g", "update-environment", &names])
            .status()
            .await?;
        if !set.success() {
            return Err("Could not set tmux environment update names".into());
        }
        Some(previous)
    } else {
        let sessions = tmux_command()
            .arg("-S")
            .arg(&socket)
            .arg("list-sessions")
            .output()
            .await?;
        if sessions.status.success() {
            return Err("Could not inspect existing tmux environment setting".into());
        }
        None
    };
    let created = tmux_command()
        .arg("-S")
        .arg(&socket)
        .args([
            "new-session",
            "-d",
            "-P",
            "-F",
            "#{pane_id}",
            "-s",
            session,
            "-n",
            name,
        ])
        .arg(binary)
        .args(arguments)
        .output()
        .await;
    if let Some(previous) = previous {
        let restored = tmux_command()
            .arg("-S")
            .arg(&socket)
            .args(["set-option", "-g", "update-environment", &previous])
            .status()
            .await;
        if !matches!(restored, Ok(status) if status.success()) {
            if created.as_ref().is_ok_and(|output| output.status.success()) {
                let _ = tmux_command()
                    .arg("-S")
                    .arg(&socket)
                    .args(["kill-session", "-t", &format!("={session}")])
                    .status()
                    .await;
            }
            return Err("Could not restore tmux environment update names".into());
        }
    }
    Ok(created?)
}

/// Fixed target used by the shipped tmux launchers. Preserve the accepted
/// current-environment handoff without changing an unrelated terminal server.
pub(crate) async fn launcher_session(name: &str, launch_id: &str) -> Result<Value, Error> {
    // Cover environment transfer and arrangement together: two different
    // agents can create their windows concurrently in the same instance.
    let path = crate::host_platform::config_dir().join("data/tmux-launch.lock");
    let _lock =
        tokio::task::spawn_blocking(move || crate::host_platform::lock_host_state(&path)).await??;
    let agent = crate::host_agents::list()?
        .into_iter()
        .find(|agent| agent.name == name)
        .ok_or("agent is not configured")?;
    let record = read_json(&launch_path(name))?.ok_or("no prepared launch")?;
    if record["launch_id"] != launch_id
        || record["agent_id"] != agent.id
        || record["state"] != "starting"
    {
        return Err("no matching prepared tmux launch".into());
    }
    let kind = record
        .pointer("/launcher/kind")
        .and_then(Value::as_str)
        .unwrap_or("");
    let pane = match kind {
        "tmux-window" => false,
        "tmux-pane" => true,
        // Custom launchers retain their script identity for hooks and attach.
        // The shipped preset they delegate to supplies its own layout.
        "script" | "manager" => match std::env::var("SAFEYOLO_TMUX_LAYOUT").as_deref() {
            Ok("window") => false,
            Ok("pane") => true,
            _ => return Err("custom launcher did not select a shipped tmux layout".into()),
        },
        _ => return Err("prepared launch does not select a tmux preset".into()),
    };
    let session = record["tmux_session"]
        .as_str()
        .ok_or("tmux session missing")?;
    let socket = crate::host_platform::config_dir().join("data/tmux.sock");
    let temporary = format!("sy-launch-{}", launch_id);
    let arguments = vec![
        "--config".to_owned(),
        crate::host_platform::config_path()
            .to_string_lossy()
            .into_owned(),
        "agent".to_owned(),
        "entrypoint".to_owned(),
        name.to_owned(),
        launch_id.to_owned(),
    ];
    let output = tmux_session_with_current_env(
        &temporary,
        name,
        &crate::host_platform::config_dir().join("bin/safeyolo"),
        &arguments,
    )
    .await?;
    if !output.status.success() {
        return Err(format!(
            "could not create agent terminal: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    // Each launch gets the caller's environment in its temporary session.
    // Moving its pane/window retains it without changing other live agents.
    let existing = tmux_command()
        .arg("-S")
        .arg(&socket)
        .args(["has-session", "-t", &format!("={session}")])
        .output()
        .await?;
    let mut arrange = tmux_command();
    arrange.arg("-S").arg(&socket);
    if !existing.status.success() {
        arrange.args(["rename-session", "-t", &format!("={temporary}"), session]);
    } else {
        arrange.args([
            if pane { "join-pane" } else { "move-window" },
            "-d",
            "-s",
            &format!("={temporary}:"),
            "-t",
            &format!("={session}:"),
        ]);
    }
    let moved = arrange.output().await?;
    if !moved.status.success() {
        // A short command may have completed before arrangement. Its actual
        // exit record remains authoritative; no replacement is launched.
        let current = read_json(&launch_path(name))?.ok_or("launch record disappeared")?;
        if current["launch_id"] != launch_id
            || !matches!(current["state"].as_str(), Some("exited" | "failed"))
        {
            return Err(format!(
                "could not arrange agent terminal: {}",
                String::from_utf8_lossy(&moved.stderr)
            )
            .into());
        }
    }
    // The socket was selected with -S. Only the pane needs discovery.
    let target = String::from_utf8(output.stdout)?;
    let pane = target.trim();
    if pane
        .strip_prefix('%')
        .is_none_or(|number| number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return Err("tmux did not report a valid pane for this launch".into());
    }
    // The pane can be ready before its entrypoint claims the launch. Bind it
    // here too, so a delegating script can prove that startup is still active.
    let identified = tmux_command()
        .arg("-S")
        .arg(&socket)
        .args([
            "set-option",
            "-p",
            "-t",
            pane,
            "@safeyolo_launch_id",
            launch_id,
        ])
        .output()
        .await?;
    if !identified.status.success() {
        let current = read_json(&launch_path(name))?.ok_or("launch record disappeared")?;
        if current["launch_id"] != launch_id
            || !matches!(current["state"].as_str(), Some("exited" | "failed"))
        {
            return Err("Could not identify agent tmux pane".into());
        }
    } else {
        name_terminal(&socket.to_string_lossy(), pane, name, true).await?;
    }
    Ok(json!({"tmux_socket":socket,"pane_id":pane}))
}

fn read_json(path: &std::path::Path) -> Result<Option<Value>, Error> {
    crate::guest_commands::read_state(path)
}

pub(crate) fn selected_launcher(agent: &Agent) -> Result<Value, Error> {
    let configured = match &agent.launcher {
        Some(launcher) => Some(launcher.clone()),
        None => {
            crate::native_config::host_settings()?
                .agent_launcher
                .default
        }
    };
    launcher_selection(agent, configured)
}

fn launcher_selection(agent: &Agent, configured: Option<String>) -> Result<Value, Error> {
    let (value, source) = match configured {
        Some(value) if agent.launcher.is_some() => (value, "agent"),
        Some(value) => (value, "host default"),
        None => ("tmux-window".to_owned(), "built-in"),
    };
    let kind = if value == "interactive" {
        "tmux-window"
    } else if value.starts_with("manager:") {
        "manager"
    } else if value.starts_with('/') {
        "script"
    } else {
        value.as_str()
    };
    let script = match kind {
        "tmux-window" | "tmux-pane" => Some(
            crate::host_platform::config_dir()
                .join("assets/launchers")
                .join(format!("{kind}.sh"))
                .to_string_lossy()
                .into_owned(),
        ),
        "manager" => {
            let path = value
                .strip_prefix("manager:")
                .ok_or("manager path is missing")?;
            if !std::path::Path::new(path).is_absolute() {
                return Err("host manager requires an absolute script path".into());
            }
            Some(path.to_owned())
        }
        "script" => Some(value.clone()),
        "supervisor" => None,
        _ => return Err(format!("unsupported agent launcher: {kind}").into()),
    };
    let mut result = json!({"kind":kind,"source":source});
    if let Some(script) = script {
        result["script"] = script.into();
    }
    Ok(result)
}

fn harness(agent: &Agent) -> Option<&'static str> {
    let script = std::path::Path::new(agent.host_script.as_deref()?);
    crate::host_harness::from_script(script)
        .map(|h| h.name)
        .or_else(|| (script.file_name()? == "mise-shell-host-setup.sh").then_some("shell"))
}

#[cfg(target_os = "linux")]
pub use safeyolo_coord_client::process_identity::process_token;
#[cfg(target_os = "macos")]
pub fn process_token(pid: i64) -> Option<String> {
    crate::host_platform::macos_process_token(pid)
}

pub(super) fn process_matches(record: &Value, pid_key: &str, token_key: &str) -> bool {
    let Some(pid) = record.get(pid_key).and_then(Value::as_i64) else {
        return false;
    };
    let Some(token) = record.get(token_key).and_then(Value::as_str) else {
        return false;
    };
    process_token(pid).as_deref() == Some(token)
}

fn supervisor_state(name: &str) -> Result<Option<Value>, Error> {
    let Some(state) = read_json(&supervisor_path(name))? else {
        return Ok(None);
    };
    if state.get("schema_version").and_then(Value::as_i64) != Some(1)
        || state.get("name").and_then(Value::as_str) != Some(name)
        || !state.get("command").is_some_and(Value::is_string)
    {
        return Err("invalid command supervisor state".into());
    }
    Ok(Some(state))
}

fn validate_supervisor_observation(
    name: &str,
    agent_id: &str,
    record: &Value,
    run_id: &Value,
    supervisor: &Value,
) -> Result<(), Error> {
    if run_id.as_str().is_none_or(str::is_empty)
        || record["agent_id"] != agent_id
        || record["name"] != name
        || record["launch_id"].as_str().is_none_or(str::is_empty)
        || record["command"]
            .as_str()
            .is_none_or(|command| command.trim().is_empty())
        || supervisor["schema_version"] != 1
        || supervisor["name"] != name
        || supervisor["generation"] != *run_id
        || supervisor["supervision_id"] != record["launch_id"]
        || supervisor["command"] != record["command"]
        || supervisor["runtime_owner"] != "guest-pid1"
        || !matches!(
            supervisor["state"].as_str(),
            Some("starting" | "running" | "restarting" | "stopped" | "failed" | "exited")
        )
    {
        return Err("guest supervisor does not match the current agent, run or launch; command state is unknown".into());
    }
    Ok(())
}

async fn checked_supervisor_state(
    agent: &Agent,
    record: &Value,
    run_id: &Value,
) -> Result<Value, Error> {
    let output = crate::host_platform::guest_command_output(
        &agent.name,
        "/safeyolo/safeyolo-guest supervise check",
        std::time::Duration::from_secs(5),
    )
    .await?;
    if !output.status.success() {
        return Err(
            "guest supervisor check failed; run agent diagnostics to inspect command state".into(),
        );
    }
    let supervisor: Value = serde_json::from_slice(&output.stdout)?;
    validate_supervisor_observation(&agent.name, &agent.id, record, run_id, &supervisor)?;
    let current = read_json(&launch_path(&agent.name))?
        .ok_or("host launch disappeared during the guest check; command state is unknown")?;
    for key in [
        "agent_id",
        "name",
        "launch_id",
        "command",
        "launcher",
        "state",
    ] {
        if current[key] != record[key] {
            return Err(
                "host launch changed during the guest check; command state is unknown".into(),
            );
        }
    }
    if crate::host_runs::id(&agent.name)?
        != format!(
            "safeyolo-{}",
            run_id.as_str().ok_or("sandbox generation is missing")?
        )
    {
        return Err(
            "sandbox generation changed during the guest check; command state is unknown".into(),
        );
    }
    Ok(supervisor)
}

fn confirm_observed_command(agent: &Agent, record: &Value, run_id: &Value) -> Result<bool, Error> {
    let _lock = LaunchLock::acquire(&agent.name)?;
    let Some(mut current) = read_json(&launch_path(&agent.name))? else {
        return Ok(false);
    };
    if [
        "agent_id",
        "name",
        "launch_id",
        "command",
        "launcher",
        "runner_pid",
        "runner_token",
        "pid",
        "process_token",
    ]
    .iter()
    .any(|key| current[key] != record[key])
        || !matches!(current["state"].as_str(), Some("launching" | "running"))
        || !process_matches(&current, "runner_pid", "runner_token")
        || !process_matches(&current, "pid", "process_token")
        || crate::host_runs::id(&agent.name)?
            != format!(
                "safeyolo-{}",
                run_id.as_str().ok_or("sandbox generation is missing")?
            )
    {
        return Ok(false);
    }
    if current["state"] == "launching" {
        // Remember confirmation so a later missing observation stays unknown.
        // Recheck under the launch lock; never rewind stop or exit completion.
        current["state"] = "running".into();
        write_json(&launch_path(&agent.name), &current)?;
    }
    Ok(true)
}

pub(crate) struct Inventory {
    config: Result<crate::Config, Error>,
    lifecycle: Result<Option<rusqlite::Connection>, Error>,
}

impl Inventory {
    pub(crate) fn new() -> Self {
        let config = crate::native_config::read(&crate::host_platform::config_path());
        let lifecycle = (|| {
            let root = crate::host_platform::config_dir();
            if crate::coord_rooms::directory(&root)?
                .join("v0.db")
                .try_exists()?
            {
                return Ok(Some(crate::coord_rooms::open(&root)?));
            }
            Ok(None)
        })();
        Self { config, lifecycle }
    }

    pub(crate) async fn observe(&mut self, agent: &Agent) -> Result<Value, Error> {
        let sandbox = crate::host_runs::observe(&agent.name).await;
        let mut row = runtime_observation(agent, sandbox, &self.config).await?;
        let receipt = match &self.lifecycle {
            Ok(Some(store)) => scheduled::load(store, &agent.id),
            Ok(None) => Ok(None),
            Err(error) => Err(error.to_string().into()),
        };
        row["lifecycle"] =
            scheduled::observation_with_receipt(agent, &row["runtime_state"], receipt);
        Ok(row)
    }
}

pub async fn runtime(agent: &Agent) -> Result<Value, Error> {
    Inventory::new().observe(agent).await
}

async fn runtime_observation(
    agent: &Agent,
    sandbox: Value,
    config: &Result<crate::Config, Error>,
) -> Result<Value, Error> {
    let mut proxy_attachment = match config {
        Ok(config) => match config
            .listeners
            .iter()
            .find(|entry| entry.agent_id == agent.name)
        {
            Some(listener) => {
                let reachable = crate::host_commands::proxy_live()
                    && tokio::time::timeout(
                        std::time::Duration::from_secs(1),
                        tokio::net::UnixStream::connect(&listener.socket_path),
                    )
                    .await
                    .is_ok_and(|connected| connected.is_ok());
                json!({"state":if reachable {"ready"} else {"unavailable"}, "socket":listener.socket_path})
            }
            None => {
                json!({"state":"absent","next_action":"start the configured agent to prepare its proxy listener"})
            }
        },
        Err(error) => json!({"state":"unknown","error":error.to_string()}),
    };
    proxy_attachment["probe_origin"] = json!("host to configured agent Unix socket");
    let live_mounts = if sandbox["runtime_state"] == "stopped" {
        json!([])
    } else {
        match crate::host_runs::read(&agent.name) {
            Ok(run) => run
                .filter(|run| run["run_id"] == sandbox["run_id"])
                .map_or(Value::Null, |run| {
                    crate::host_mounts::observed(&agent.name, &run)
                }),
            Err(error) => json!({"state":"unknown","error":error.to_string()}),
        }
    };
    let effective_mounts = live_mounts.as_array().map_or_else(
        || live_mounts.clone(),
        |shares| {
            json!(
                shares
                    .iter()
                    .filter(|share| share["state"] != "removed")
                    .collect::<Vec<_>>()
            )
        },
    );
    let effective_configuration = if sandbox["runtime_state"] == "stopped" {
        Value::Null
    } else {
        crate::guest_commands::read_state(
            &agent_dir(&agent.name).join("config-share/host-launch-context.json"),
        )
        .ok()
        .flatten()
        .filter(|context| context["generation"] == sandbox["run_id"])
        .map_or(Value::Null, |context| {
            let mut effective = json!({
                "workspace":context["workspace"], "memory_mb":context["memory_mb"],
                "extra_shares":if effective_mounts.is_null() {context["extra_shares"].clone()} else {effective_mounts.clone()}
            });
            if cfg!(target_os = "macos") {
                // The VM helper applies the framework's CPU maximum.
                effective["cpus"] = sandbox["backend"]["vm"]["cpus"].clone();
                effective["block_disks"] = context["block_disks"].clone();
            }
            effective
        })
    };
    let ready = sandbox["exec"] == true;
    let (record, record_error) = match read_json(&launch_path(&agent.name)) {
        Ok(Some(record)) if record["agent_id"] == agent.id && record["name"] == agent.name => {
            (Some(record), None)
        }
        Ok(Some(_)) => (
            None,
            Some("stored launcher identity does not match this agent".to_owned()),
        ),
        Ok(None) => (None, None),
        Err(error) => (
            None,
            Some(format!("coding-agent record is unreadable: {error}")),
        ),
    };
    let mut launcher = record
        .as_ref()
        .and_then(|value| value.get("launcher"))
        .cloned()
        .unwrap_or_else(|| {
            match config
                .as_ref()
                .ok()
                .and_then(|cfg| cfg.native_settings.as_ref())
            {
                Some(settings) => launcher_selection(
                    agent,
                    agent
                        .launcher
                        .clone()
                        .or_else(|| settings.agent_launcher.default.clone()),
                ),
                None => selected_launcher(agent),
            }
            .unwrap_or_else(|error| json!({"kind":"unknown","error":error.to_string()}))
        });
    let mut state = "stopped".to_owned();
    let mut launch_id = Value::Null;
    let mut exit_code = Value::Null;
    let mut error = record_error
        .as_ref()
        .map_or(Value::Null, |error| error.clone().into());
    if record_error.is_some() {
        state = "unknown".into();
    }
    let mut hook_errors = json!([]);
    if let Some(record) = record.as_ref() {
        if let Some(value) = record.get("launcher") {
            launcher = value.clone();
        }
        launch_id = record.get("launch_id").cloned().unwrap_or(Value::Null);
        exit_code = record.get("exit_code").cloned().unwrap_or(Value::Null);
        error = record.get("error").cloned().unwrap_or(Value::Null);
        hook_errors = record
            .get("hook_errors")
            .cloned()
            .unwrap_or_else(|| json!([]));
        let recorded = record
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        if !ready {
            if matches!(
                recorded,
                "launching" | "running" | "restarting" | "stopping" | "finishing"
            ) && process_matches(record, "runner_pid", "runner_token")
            {
                state = "finishing".to_owned();
            }
        } else if launcher.get("kind").and_then(Value::as_str) == Some("supervisor")
            && record["supervisor_origin"] != "host"
        {
            if recorded == "starting" {
                state = "starting".to_owned();
            } else {
                match checked_supervisor_state(agent, record, &sandbox["run_id"]).await {
                    Ok(supervisor) => {
                        state = supervisor["state"]
                            .as_str()
                            .ok_or("guest supervisor state is missing")?
                            .to_owned();
                        error = supervisor
                            .get("last_stderr")
                            .cloned()
                            .unwrap_or(Value::Null);
                    }
                    Err(supervisor_error) => {
                        state = "unknown".into();
                        error = supervisor_error.to_string().into();
                    }
                }
            }
        } else {
            state = recorded.to_owned();
            if matches!(
                recorded,
                "launching" | "running" | "restarting" | "stopping" | "finishing"
            ) && record.get("runner_pid").is_some()
                && !process_matches(record, "runner_pid", "runner_token")
            {
                state = "exited".to_owned();
                if error.is_null() {
                    error = "Launch process exited without recording its result".into();
                }
            } else if record["supervisor_origin"] == "host"
                && matches!(recorded, "running" | "restarting")
            {
                state = recorded.to_owned();
            } else if recorded == "running"
                || (recorded == "launching" && record.get("pid").is_some())
            {
                state = if process_matches(record, "pid", "process_token") {
                    recorded
                } else if record.get("runner_pid").is_some() {
                    "finishing"
                } else {
                    "exited"
                }
                .to_owned();
            } else if recorded == "starting"
                && matches!(
                    launcher.get("kind").and_then(Value::as_str),
                    Some("tmux-window" | "tmux-pane" | "script" | "manager")
                )
                && !terminal_live(record).await
            {
                // An unclaimed terminal launch is pending only while its
                // owned pane is live. A returned script result is not proof.
                state = "unknown".into();
                error = "recorded terminal is absent or belongs to another launch; command startup is unverified".into();
            }
        }
    }
    // The checked supervisor already proves its exact managed command. The
    // generic observer still detects manual commands after a terminal launch,
    // but cannot promote an unverified managed launch to running/observed.
    if ready
        && (launcher["kind"] != "supervisor"
            || matches!(state.as_str(), "stopped" | "exited" | "failed"))
    {
        match crate::host_platform::coding_agent_observation(&agent.name).await {
            Ok(observed) if observed == "running" => {
                if launch_id.is_null() || matches!(state.as_str(), "stopped" | "exited" | "failed")
                {
                    state = "manual".into();
                    launcher = json!({"kind":"manual","source":"observed guest command"});
                } else if state == "unknown" {
                    state = "observed".into();
                } else if state == "launching"
                    && let Some(record) = record.as_ref().filter(|record| record["pid"].is_number())
                {
                    match confirm_observed_command(agent, record, &sandbox["run_id"]) {
                        Ok(true) => state = "running".into(),
                        Ok(false) => {
                            state = "unknown".into();
                            error = "host launch or sandbox generation changed during the guest check; command state is unknown".into();
                        }
                        Err(confirmation_error) => {
                            state = "unknown".into();
                            error = confirmation_error.to_string().into();
                        }
                    }
                }
            }
            Ok(_) if state == "running" => {
                state = "unknown".into();
                error = "host transport is live but no configured coding agent was detected".into();
            }
            Err(observation_error) => {
                state = "unknown".into();
                error = observation_error.to_string().into();
            }
            _ => {}
        }
    } else if !ready && sandbox["runtime_state"] != "stopped" {
        state = "unknown".into();
    } else if !ready && state != "finishing" {
        state = "stopped".into();
    }
    // Project attachment after guest confirmation, which can promote this
    // observation from launching to running. Delegating scripts retain their
    // hook/attach identity but expose the same recorded tmux pane facts.
    let mut attachable = state == "running"
        && !matches!(
            launcher.get("kind").and_then(Value::as_str),
            Some("interactive" | "supervisor")
        );
    if let Some(record) = record.as_ref()
        && (matches!(
            launcher.get("kind").and_then(Value::as_str),
            Some("tmux-window" | "tmux-pane")
        ) || (matches!(
            launcher.get("kind").and_then(Value::as_str),
            Some("script" | "manager")
        ) && (record.get("pane_id").is_some() || record.get("tmux_socket").is_some())))
    {
        attachable = terminal_live(record).await;
    }
    Ok(json!({
        "agent_id":agent.id,"name":agent.name,"configured":true,
        "sandbox_state":sandbox["runtime_state"],"runtime_state":sandbox["runtime_state"],
        "control_state":sandbox["control_state"],"run_id":sandbox["run_id"],
        "runtime_error":sandbox["error"],"next_action":sandbox["next_action"],
        "exec":sandbox["exec"],"port_forward":sandbox["port_forward"],
        "proxy_attachment":proxy_attachment,"traffic":{"state":"unknown","source":"proxy traffic telemetry"},
        "effective_configuration":effective_configuration,
        "live_mounts":live_mounts,"live_mounts_source":"current-run receipts and observed file-server availability; partial states require retry or explicit stop/start",
        "next_start_configuration":{"workspace":agent.folder,"cpus":agent.cpus.unwrap_or(crate::host_agents::DEFAULT_CPUS),"memory_mb":agent.memory_mb.unwrap_or(4096),"mounts":agent.mounts,"disks":agent.disks},
        "terminal_state":if attachable {"running"} else {"absent"},
        "agent_state":state,"launcher":launcher,"attachable":attachable,
        "launch_id":launch_id,"exit_code":exit_code,"error":error,
        "launch_configuration":record.as_ref().and_then(|record|record.get("configuration")),
        "hook_errors":hook_errors,"harness":harness(agent),
        "harness_capabilities":agent.host_script.as_deref().and_then(|path| crate::host_harness::from_script(std::path::Path::new(path)))
    }))
}

pub async fn operate(operation: &str, agent_id: Option<&str>) -> Result<Value, Error> {
    let agents = crate::host_agents::list()?;
    if operation == "list" && agent_id.is_none() {
        let mut inventory = Inventory::new();
        let mut observed = Vec::with_capacity(agents.len());
        for agent in &agents {
            let mut row = match inventory.observe(agent).await {
                Ok(value) => value,
                Err(error) => {
                    json!({"agent_id":agent.id,"name":agent.name,"sandbox_state":"unknown","runtime_state":"unknown","control_state":"unknown","agent_state":"unknown","terminal_state":"unknown","attachable":false,"exec":false,"error":error.to_string(),"next_action":"inspect agent diagnostics; existing runtime evidence is preserved"})
                }
            };
            row["host_script"] = json!(agent.host_script);
            if row["next_start_configuration"].is_null() {
                row["next_start_configuration"] = json!({"workspace":agent.folder,"cpus":agent.cpus.unwrap_or(crate::host_agents::DEFAULT_CPUS),"memory_mb":agent.memory_mb.unwrap_or(4096),"mounts":agent.mounts,"disks":agent.disks});
            }
            observed.push(row);
        }
        observed.sort_by(|left, right| left["name"].as_str().cmp(&right["name"].as_str()));
        return Ok(json!({"agents":observed}));
    }
    let selected = agent_id
        .map(|id| crate::host_agents::by_id(&agents, id))
        .transpose()
        .map(Option::flatten);
    let result = match selected {
        Ok(Some(agent)) => match operation {
            "start" | "start-interactive" | "start-foreground" | "sandbox-start" => {
                start(agent, operation, None, None, false).await
            }
            "status" => runtime(agent).await,
            "stop" => stop(agent, None).await,
            "cleanup" => cleanup(agent).await,
            _ => Ok(json!({"error":"invalid host operation","status_code":400})),
        },
        Ok(None) => Ok(json!({"error":"Agent not found","status_code":404})),
        Err(error) => Err(error),
    };
    match result {
        Ok(value) => Ok(value),
        Err(error) => {
            Ok(json!({"error":format!("Agent operation failed: {error}"),"status_code":500}))
        }
    }
}

pub async fn start(
    agent: &Agent,
    operation: &str,
    setup_lock: Option<SetupLock>,
    arguments: Option<&[String]>,
    allow_unowned: bool,
) -> Result<Value, Error> {
    start_authorized(
        agent,
        operation,
        setup_lock,
        arguments,
        allow_unowned,
        &|| Ok(()),
        PolicySource::Saved,
    )
    .await
}

pub(crate) async fn start_authorized(
    agent: &Agent,
    operation: &str,
    setup_lock: Option<SetupLock>,
    arguments: Option<&[String]>,
    allow_unowned: bool,
    check: &(dyn Fn() -> Result<(), Error> + Send + Sync),
    source: PolicySource<'_>,
) -> Result<Value, Error> {
    scheduled::start(
        agent,
        operation,
        setup_lock,
        arguments,
        allow_unowned,
        check,
        source,
    )
    .await
}

pub(super) async fn start_inner(
    agent: &Agent,
    operation: &str,
    setup_lock: Option<SetupLock>,
    arguments: Option<&[String]>,
    allow_unowned: bool,
    check: &(dyn Fn() -> Result<(), Error> + Send + Sync),
    source: PolicySource<'_>,
) -> Result<Value, Error> {
    let interactive = operation == "start-interactive";
    let foreground = operation == "start-foreground";
    source.agent(agent)?;
    let lock_root = agent_dir(&agent.name);
    let _lock = match setup_lock {
        Some(lock) => lock,
        None => {
            tokio::task::spawn_blocking(move || SetupLock::acquire_in(&lock_root, None)).await??
        }
    };
    let configured = source.agent(agent)?;
    if matches!(source, PolicySource::Active(_))
        && serde_json::to_value(&configured.lifecycle)? != serde_json::to_value(&agent.lifecycle)?
    {
        return Err("worker lifecycle changed before start".into());
    }
    let reauthorize = || -> Result<(), Error> {
        check()?;
        if matches!(source, PolicySource::Active(_))
            && serde_json::to_value(source.agent(&configured)?)?
                != serde_json::to_value(&configured)?
        {
            return Err("active worker configuration changed during start".into());
        }
        Ok(())
    };
    let check = &reauthorize;
    let mut current = configured.clone();
    // Only the local CLI can supply these one-run values. Admin accepts
    // named lifecycle actions against host-owned configuration.
    if let Some(arguments) = arguments {
        current.user_default_args = arguments.to_vec();
    }
    current.dangerously_allow_unowned |= allow_unowned;
    let agent = &current;
    let observed = runtime(agent).await?;
    check()?;
    let mut result: Result<Value, Error> = async {
    let state = observed
        .get("agent_state")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    if reuses_current_launch(&observed) {
        return Ok(observed);
    }
    if !matches!(state, "stopped" | "exited" | "failed") {
        return Ok(json!({"error":format!("Agent cannot start while {state}"),"status_code":409}));
    }
    if !matches!(
        observed["runtime_state"].as_str(),
        Some("running" | "stopped")
    ) {
        return Err(
            "sandbox runtime is degraded or unknown; inspect agent diagnostics before starting"
                .into(),
        );
    }
    let launcher = validate_start_launcher(agent, operation, source)?;
    let workspace = crate::host_boot::workspace(
        std::path::Path::new(agent.folder.as_deref().ok_or("missing workspace")?),
        agent.dangerously_allow_unowned,
    )?;
    if observed["runtime_state"] == "stopped" {
        scheduled::release_previous_scope(agent)?;
        if observed["backend"].is_object() {
            crate::host_platform::stop_sandbox(&agent.name).await?;
        }
        #[cfg(target_os = "linux")]
        {
            crate::linux_host::shares::cleanup_stopped(&agent.name).await?;
            crate::linux_host::worker_memory::cleanup(&agent.name).await?;
        }
        clear_stopped_command_state(&agent.name)?;
        let slot = crate::host_agents::reserve_network_slot(&agent.name)?;
        let address = u32::from(slot) + 1;
        let ip = format!("10.200.{}.{}", address / 256, address % 256);
        let run_id = scheduled::planned_run(agent)?
            .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());
        crate::host_boot::stage_with_policy(agent, &ip, &run_id, source).await?;
        let mut run = json!({"name":agent.name,"agent_id":agent.id,"run_id":run_id,"ip":ip,"state":"starting"});
        #[cfg(target_os = "linux")]
        if let Some(previous) = crate::host_runs::read(&agent.name)?
            && previous["worker_memory"].is_object()
        {
            run["previous_worker_memory"] = previous["worker_memory"].clone();
        }
        if cfg!(target_os = "linux") {
            // An observer can retain this receipt across its runsc state query.
            // Mark the new run unready from its first publication.
            run["linux"] = json!({"extra_share_startup":"starting"});
        }
        let prepared: Result<(), Error> = async {
            crate::host_runs::save(&agent.name, &run)?;
            sync_agent_listeners(Some((&agent.name, Some(&ip))), source).await
        }
        .await;
        if let Err(error) = prepared {
            if let Err(rollback) = rollback_preboot_start_with_policy(agent, &run, source).await {
                return Err(format!("{error}; preboot rollback failed: {rollback}").into());
            }
            return Err(error);
        }
        let memory_mb = agent.memory_mb.unwrap_or(4096);
        #[cfg(target_os = "macos")]
        let boot = {
            let child = match crate::host_platform::spawn_vz_helper(
                &agent.name,
                &ip,
                memory_mb as u64,
                agent.rootfs_overlay.as_deref() == Some("memory"),
            ) {
                Ok(child) => child,
                Err(error) => {
                    if let Err(rollback) =
                        rollback_preboot_start_with_policy(agent, &run, source).await
                    {
                        return Err(format!("{error}; preboot rollback failed: {rollback}").into());
                    }
                    return Err(error.into());
                }
            };
            crate::host_platform::wait_vz_start(&agent.name, child).await
        };
        #[cfg(not(target_os = "macos"))]
        let boot = crate::host_platform::start_sandbox(
            &agent.name,
            &ip,
            memory_mb as u64,
            agent.rootfs_overlay.as_deref() == Some("memory"),
        )
        .await;
        if let Err(error) = boot {
            #[cfg(target_os = "linux")]
            let error = match error {
                crate::host_platform::LinuxStartError::BeforeBackend(error) => {
                    if let Err(rollback) =
                        rollback_preboot_start_with_policy(agent, &run, source).await
                    {
                        return Err(format!("{error}; preboot rollback failed: {rollback}").into());
                    }
                    return Err(error.into());
                }
                crate::host_platform::LinuxStartError::Backend(error) => error,
            };
            let mut failures = Vec::new();
            if let Err(rollback) = sync_agent_listeners(Some((&agent.name, None)), source).await {
                failures.push(format!("listener rollback failed: {rollback}"));
            }
            if !failures.is_empty() {
                return Err(format!("{error}; {}", failures.join("; ")).into());
            }
            return Err(error.into());
        }
    }
    crate::signals::before_work(&crate::host_platform::config_dir(), &agent.name, source).await?;
    check()?;
    if operation == "sandbox-start" {
        return runtime(agent).await;
    }
    stop_supervisor(&agent.name).await?;
    let debug_command = interactive && agent.launcher.as_deref() == Some("supervisor");
    let launch_id = format!("launch-{}", uuid::Uuid::new_v4().simple());
    let command = format!(
        "export SAFEYOLO_GUEST_LAUNCH_ID={}; {}",
        shell_quote(&launch_id),
        configured_guest_command(agent, debug_command)?
    );
    let timestamp =
        time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339)?;
    let session = tmux_session()?;
    let host_config = if !debug_command && agent.launcher.as_deref() == Some("supervisor") {
        crate::factory::host_supervisor_config(&crate::host_platform::config_dir(), &agent.name)?
    } else { None };
    let mut record = json!({
        "name":agent.name,"agent_id":agent.id,"launch_id":launch_id,
        "launcher":launcher,"workspace":workspace,"mode":if foreground {"foreground"} else {"background"},
        "command":command,"state":"starting","tmux_session":session,
        "started_at":timestamp,"requester_pid":std::process::id(),
        "configuration":serde_json::to_value(agent)?,
        "requester_token":process_token(std::process::id() as i64)
    });
    if let Some(config) = host_config {
        record["supervisor_origin"] = json!("host");
        record["coord_supervisor_config"] = serde_json::to_value(config)?;
        record["harness_args"] = json!(agent.user_default_args.iter().filter(|a| a.as_str() != "--confirm-fresh-identity").collect::<Vec<_>>());
        record["confirm_fresh_identity"] = json!(agent.user_default_args.iter().any(|a| a == "--confirm-fresh-identity"));
    }
    {
        let _launch_lock = LaunchLock::acquire(&agent.name)?;
        check()?;
        write_json(&launch_path(&agent.name), &record)?;
    }
    if foreground {
        return Ok(record);
    }
    let result = invoke_launcher(agent, &record, source).await;
    if let Err(error) = result {
        update_launch(
            &agent.name,
            &launch_id,
            &serde_json::Map::from_iter([
                ("state".to_owned(), "failed".into()),
                ("error".to_owned(), error.to_string().into()),
            ]),
        )?;
        return Err(error);
    }
    crate::host_events::write(
        &agent.name,
        "agent.started",
        "agent",
        format!("Agent {} started", agent.name),
        None,
        json!({}),
    );
    runtime(agent).await
    }.await;
    if let Ok(observed) = &mut result {
        let capture = crate::kernel_vmcore::observe(agent, observed).await;
        observed["vmcore"] = capture;
    }
    if !result.as_ref().is_ok_and(|value| {
        value["status_code"]
            .as_u64()
            .is_none_or(|status| status < 400)
    }) {
        // The lifecycle lock still binds the failed attempt to these source
        // operands. Keep the fact even if audit or notification is unavailable.
        let run = crate::host_runs::read(&agent.name).ok().flatten();
        let launch = read_json(&launch_path(&agent.name)).ok().flatten();
        let failure = json!({"event_id":format!("evt-{}",uuid::Uuid::new_v4().simple()),
            "name":agent.name,"agent_id":agent.id,"run_id":run.as_ref().map(|run| &run["run_id"]),
            "launch_id":launch.as_ref().map(|launch| &launch["launch_id"]),
            "operation":operation,"at":time::OffsetDateTime::now_utc().unix_timestamp(),
            "source":"host_start","reason":"The host start request failed; inspect current runtime and operator diagnostics before retrying."});
        if let Err(error) = write_json(
            &agent_dir(&agent.name).join("last-start-failure.json"),
            &failure,
        ) {
            eprintln!("Failed start could not retain its operational reference: {error}");
        }
    } else if let Ok(Some(mut failure)) =
        read_json(&agent_dir(&agent.name).join("last-start-failure.json"))
        && failure["agent_id"] == agent.id
        && failure["recovery"].is_null()
    {
        let value = result.as_ref().expect("successful start");
        failure["recovery"] = json!({"at":time::OffsetDateTime::now_utc().unix_timestamp(),
            "run_id":value["run_id"],"launch_id":value["launch_id"]});
        if let Err(error) = write_json(
            &agent_dir(&agent.name).join("last-start-failure.json"),
            &failure,
        ) {
            eprintln!("Successful start could not retain its recovery reference: {error}");
        }
    }
    result
}

// The setup lock is held, and no backend process was spawned for this record.
// Retire it before synchronizing listeners so a failed update cannot keep
// this known preboot record active.
// A changed record or generation no longer belongs to this failed start.
pub async fn rollback_preboot_start(agent: &Agent, run: &Value) -> Result<(), Error> {
    rollback_preboot_start_with_policy(agent, run, PolicySource::Saved).await
}

async fn rollback_preboot_start_with_policy(
    agent: &Agent,
    run: &Value,
    source: PolicySource<'_>,
) -> Result<(), Error> {
    let Some(saved) = crate::host_runs::read(&agent.name)? else {
        return Ok(());
    };
    if saved != *run
        || crate::host_runs::id(&agent.name)?
            != format!(
                "safeyolo-{}",
                run["run_id"].as_str().ok_or("missing preboot generation")?
            )
        || saved["agent_id"] != agent.id
    {
        return Err("preboot runtime identity changed; saved state was preserved".into());
    }
    #[cfg(target_os = "linux")]
    crate::host_runs::require_absent_preboot_controls(&agent.name)?;
    std::fs::remove_file(crate::host_runs::path(&agent.name))?;
    sync_agent_listeners(Some((&agent.name, None)), source).await
}

/// Reuse a live launch without selecting another launcher.
pub(crate) fn reuses_current_launch(observed: &Value) -> bool {
    matches!(
        observed["agent_state"].as_str(),
        Some("starting" | "launching" | "running" | "managed" | "manual" | "observed")
    )
}

/// Resolve and protect the effective launcher before proxy or backend effects.
pub(crate) fn validate_start_launcher(
    agent: &Agent,
    operation: &str,
    source: PolicySource<'_>,
) -> Result<Value, Error> {
    crate::host_boot::validate_sandbox(agent, source)?;
    let launcher = match operation {
        "sandbox-start" => json!({"kind":"sandbox-only","source":"requested"}),
        "start-foreground" => json!({"kind":"foreground","source":"caller terminal"}),
        "start-interactive" => {
            json!({"kind":"tmux-window","source":"requested","script":crate::host_platform::config_dir().join("assets/launchers/tmux-window.sh")})
        }
        _ => selected_launcher(agent)?,
    };
    if let Some(script) = launcher.get("script").and_then(Value::as_str) {
        crate::host_boot::validate_script_for_agent(agent, script, source)?;
    }
    Ok(launcher)
}

fn configured_guest_command(agent: &Agent, interactive: bool) -> Result<String, Error> {
    let entry = if interactive {
        ".safeyolo-interactive-command"
    } else {
        ".safeyolo-command"
    };
    let path = agent_dir(&agent.name).join("home").join(entry);
    let args = agent
        .user_default_args
        .iter()
        .map(|arg| shell_quote(arg))
        .collect::<Vec<_>>();
    if path.is_file() && path.metadata()?.permissions().mode() & 0o111 != 0 {
        return Ok(format!(
            "/home/agent/{entry}{}",
            if args.is_empty() {
                String::new()
            } else {
                format!(" {}", args.join(" "))
            }
        ));
    }
    if interactive {
        return Err("The managed agent has no separate interactive entrypoint".into());
    }
    if args.is_empty() {
        Ok("exec /safeyolo/safeyolo-guest observe exec -- /bin/bash -l".to_owned())
    } else {
        Ok(format!(
            "exec /safeyolo/safeyolo-guest observe exec -- {}",
            args.join(" ")
        ))
    }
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
                    directory.join("bin/safeyolo").is_file()
                        && (directory.join("config.toml").is_file()
                            || directory.join("data/instance_id").is_file())
                })
                .map(|root| root.join("config.toml"))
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

/// Capture the ordinary terminal owner's explicit lifetime on this launch.
/// Attach clients reuse it; background/supervisor records never acquire it.
pub(crate) fn set_interactive_exit(
    agent: &Agent,
    observed: &Value,
    stop: bool,
) -> Result<(), Error> {
    let _lock = LaunchLock::acquire(&agent.name)?;
    let mut record = read_json(&launch_path(&agent.name))?.ok_or("coding launch missing")?;
    if record["launch_id"] != observed["launch_id"] || record["agent_id"] != agent.id {
        return Err("coding launch changed; lifetime was not changed".into());
    }
    if record.get("stop_on_success").is_none() {
        record["stop_on_success"] = stop.into();
        write_json(&launch_path(&agent.name), &record)?;
    }
    Ok(())
}

pub(crate) async fn finish_interactive(
    agent: &Agent,
    selected: &Value,
    attach_code: i32,
) -> Result<i32, Error> {
    let current = runtime(agent).await?;
    let command = current_instance_command()?;
    let harness = agent
        .host_script
        .as_deref()
        .and_then(|path| crate::host_harness::from_script(std::path::Path::new(path)))
        .map_or("Coding agent", |h| h.label);
    if current["launch_id"] != selected["launch_id"] || current["run_id"] != selected["run_id"] {
        return Err("Agent run changed during attachment. The current run was left intact; inspect its status before continuing.".into());
    }
    if current["agent_state"] == "running" {
        println!(
            "{}",
            crate::cli_spec::template(
                "launch",
                "detached",
                &[("name", &agent.name), ("command", &command)]
            )
        );
        return Ok(attach_code);
    }
    if current["agent_state"] != "exited" || current["exit_code"] != 0 {
        eprintln!(
            "{}",
            crate::cli_spec::template(
                "launch",
                "failed_exit",
                &[
                    ("harness", harness),
                    ("code", &crate::operator_output::text(&current["exit_code"])),
                    ("name", &agent.name),
                    ("command", &command)
                ]
            )
        );
        return Ok(if attach_code == 0 { 1 } else { attach_code });
    }
    let record = read_json(&launch_path(&agent.name))?.ok_or("coding launch missing")?;
    if record["stop_on_success"] != true {
        return Ok(0);
    }
    let ownership = if record["launcher"]["kind"] == "supervisor" {
        Some("supervised")
    } else if agent
        .lifecycle
        .as_ref()
        .is_some_and(|configuration| configuration.mode != scheduled::Mode::OnDemand)
    {
        Some("scheduled or continuous")
    } else {
        let publications = crate::native_client::admin(
            &crate::host_platform::config_path(),
            &format!("/admin/agents/{}/web", agent.id),
            hyper::Method::GET,
            Value::Null,
            std::time::Duration::from_secs(5),
        )
        .await?;
        if publications["publications"]
            .as_array()
            .is_some_and(|items| !items.is_empty())
        {
            Some("published service")
        } else {
            let services = crate::native_client::admin(
                &crate::host_platform::config_path(),
                "/admin/services",
                hyper::Method::GET,
                Value::Null,
                std::time::Duration::from_secs(5),
            )
            .await?;
            services["services"]
                .as_array()
                .is_some_and(|services| {
                    services
                        .iter()
                        .any(|service| service["provider"] == agent.name)
                })
                .then_some("service")
        }
    };
    if let Some(ownership) = ownership {
        println!(
            "{}",
            crate::cli_spec::template(
                "launch",
                "lifecycle_owned",
                &[
                    ("name", &agent.name),
                    ("ownership", ownership),
                    ("command", &command)
                ]
            )
        );
        return Ok(0);
    }
    let check = || -> Result<(), Error> {
        let current = read_json(&launch_path(&agent.name))?.ok_or("coding launch missing")?;
        let run = crate::host_runs::read(&agent.name)?.ok_or("sandbox run missing")?;
        if current["launch_id"] != selected["launch_id"] || run["run_id"] != selected["run_id"] {
            return Err("Agent run changed before stopping. The new run was left intact.".into());
        }
        Ok(())
    };
    match stop_authorized(agent, None, &check, PolicySource::Saved).await {
        Ok(result) if result["runtime_state"] == "stopped" => Ok(0),
        _ => Err(crate::cli_spec::template(
            "launch",
            "stop_failed",
            &[
                ("harness", harness),
                ("name", &agent.name),
                ("command", &command),
            ],
        )
        .into()),
    }
}

pub use safeyolo_audit_log::shell_quote;

fn tmux_session() -> Result<String, Error> {
    let session = crate::native_config::host_settings()?
        .agent_launcher
        .tmux_session;
    let instance =
        std::fs::read_to_string(crate::host_platform::config_dir().join("data/instance_id"))?;
    Ok(format!("{session}-{}", instance.trim()))
}

pub(crate) async fn sync_agent_listeners(
    change: Option<(&str, Option<&str>)>,
    source: PolicySource<'_>,
) -> Result<(), Error> {
    sync_agent_listener_config(change, source).await.map(|_| ())
}

pub(crate) async fn sync_agent_listener_config(
    change: Option<(&str, Option<&str>)>,
    source: PolicySource<'_>,
) -> Result<Option<crate::Config>, Error> {
    let path = crate::host_platform::config_path();
    if !path.is_file() {
        return Ok(None);
    }
    if !path.is_absolute() {
        return Err("proxy config path must be absolute".into());
    }
    let mut timing = crate::startup_timings::StartupTimings::new("listener_projection");
    let _same_process_lock = LISTENER_LOCK.lock().await;
    let lock_path = crate::host_platform::config_dir().join("data/native-listeners.lock");
    let _lock =
        tokio::task::spawn_blocking(move || crate::host_platform::lock_host_state(&lock_path))
            .await??;
    timing.record("locks");
    let cwd = crate::host_platform::config_dir();
    let bytes = std::fs::read(&path)?;
    let native = path
        .extension()
        .is_some_and(|extension| extension == "toml");
    let mut current: crate::Config = if native {
        crate::native_config::from_source(&path, std::str::from_utf8(&bytes)?)?
    } else {
        serde_json::from_slice(&bytes)?
    };
    let mut config = serde_json::to_value(&current)?;
    timing.record("configuration_read");
    let entries = config
        .get("listeners")
        .and_then(Value::as_array)
        .ok_or("agent listeners must be an array")?;
    let mut retained = Vec::new();
    for entry in entries {
        let socket = entry
            .get("socket_path")
            .and_then(Value::as_str)
            .ok_or("agent listeners need socket_path strings")?;
        let path = PathBuf::from(socket);
        let path = if path.is_absolute() {
            path
        } else {
            cwd.join(path)
        };
        let managed = crate::host_platform::is_managed_agent_listener(&crate::AgentListener {
            agent_id: entry
                .get("agent_id")
                .and_then(Value::as_str)
                .ok_or("agent listeners need agent_id strings")?
                .into(),
            socket_path: path,
            source_id: None,
        });
        if !managed {
            retained.push(entry.clone());
        }
    }
    // Offline commands reconcile all listeners from saved host definitions and
    // retained runtime evidence. Active operations update only their selected
    // listener: the active policy's authored inventory does not include every
    // retained host record. A prepared start supplies its listener before boot;
    // a failed boot removes that listener and preserves uncertain backend state.
    timing.record("retained_listeners");
    if matches!(source, PolicySource::Saved) {
        crate::host_commands::restore_attachments(&mut current).await?;
    }
    if let Some((name, ip)) = change {
        current.listeners.retain(|entry| {
            entry.agent_id != name || !crate::host_platform::is_managed_agent_listener(entry)
        });
        if let Some(ip) = ip {
            current
                .listeners
                .push(crate::host_platform::agent_proxy_listener(name, ip));
        }
    }
    for entry in &current.listeners {
        if crate::host_platform::is_managed_agent_listener(entry) {
            if entry.socket_path.as_os_str().as_bytes().len()
                > if cfg!(target_os = "macos") { 104 } else { 108 }
            {
                return Err("agent socket path exceeds platform limit".into());
            }
            retained.push(serde_json::to_value(entry)?);
        }
    }
    let changed = config["listeners"] != Value::Array(retained.clone());
    config["listeners"] = Value::Array(retained);
    current.listeners = serde_json::from_value(config["listeners"].clone())?;
    if changed {
        current.reload_id = Some(uuid::Uuid::new_v4().simple().to_string());
        config["reload_id"] = current.reload_id.clone().into();
    }
    timing.record("attachment_reconciliation");
    if changed {
        let mode = std::fs::metadata(&path)?.permissions().mode();
        let parent = path.parent().ok_or("configuration has no parent")?;
        let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
        if native {
            let mut document: toml_edit::DocumentMut = std::str::from_utf8(&bytes)?.parse()?;
            let mut listeners = toml_edit::ArrayOfTables::new();
            for entry in config["listeners"]
                .as_array()
                .ok_or("listeners must be an array")?
            {
                let mut table = toml_edit::Table::new();
                for (name, value) in entry.as_object().ok_or("listener must be a table")? {
                    table.insert(
                        name,
                        toml_edit::value(value.as_str().ok_or("listener fields must be strings")?),
                    );
                }
                listeners.push(table);
            }
            document["listeners"] = toml_edit::Item::ArrayOfTables(listeners);
            document["reload_id"] = toml_edit::value(
                current
                    .reload_id
                    .as_deref()
                    .expect("changed projection has reload ID"),
            );
            temporary.write_all(document.to_string().as_bytes())?;
        } else {
            serde_json::to_writer_pretty(&mut temporary, &config)?;
            temporary.write_all(b"\n")?;
        }
        timing.record("projection_write");
        temporary.as_file().sync_all()?;
        timing.record("file_sync");
        temporary
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(mode))?;
        temporary.persist(&path)?;
        timing.record("projection_publish");
        File::open(parent)?.sync_all()?;
        timing.record("directory_sync");
    }
    // Stop and independent recovery can update the projection while the
    // proxy is unavailable. Startup reconstructs listeners from current runs.
    if !crate::host_commands::proxy_live() {
        return Ok(Some(current));
    }
    let proxy = read_json(&cwd.join("data/proxy-process.json"))?
        .ok_or("proxy process identity is missing; run safeyolo start")?;
    if !process_matches(&proxy, "pid", "token") {
        return Err("proxy process identity is stale; run safeyolo start".into());
    }
    let readiness = config
        .get("readiness_file")
        .and_then(Value::as_str)
        .ok_or("readiness file is missing")?;
    let readiness = PathBuf::from(readiness);
    let readiness = if readiness.is_absolute() {
        readiness
    } else {
        cwd.join(readiness)
    };
    if !changed
        && std::fs::read(&readiness)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .is_some_and(|marker| {
                marker.get("pid") == proxy.get("pid")
                    && marker.get("reload_id").and_then(Value::as_str)
                        == current.reload_id.as_deref()
            })
    {
        return Ok(Some(current));
    }
    let pid = i32::try_from(proxy["pid"].as_i64().ok_or("proxy PID is missing")?)?;
    if unsafe { libc::kill(pid, libc::SIGHUP) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if let Ok(bytes) = std::fs::read(&readiness)
            && let Ok(marker) = serde_json::from_slice::<Value>(&bytes)
            && marker.get("pid") == proxy.get("pid")
            && marker.get("reload_id").and_then(Value::as_str) == current.reload_id.as_deref()
        {
            return Ok(Some(current));
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    // Admin can reach this path inside safeyolo-proxy. Use the operator CLI
    // for the selected installation even when the caller is the proxy.
    let agent = change.map_or(String::new(), |(name, _)| format!(" for {name}"));
    Err(format!(
        "The listener update was not acknowledged within 5 seconds{agent}. Its effect is uncertain. Check {} and run {} --config {} doctor before retrying.",
        shell_quote(&cwd.join("logs/proxy.log").to_string_lossy()),
        shell_quote(&cwd.join("bin/safeyolo").to_string_lossy()),
        shell_quote(&path.to_string_lossy()),
    ).into())
}

async fn invoke_launcher(
    agent: &Agent,
    record: &Value,
    source: PolicySource<'_>,
) -> Result<(), Error> {
    let kind = record
        .pointer("/launcher/kind")
        .and_then(Value::as_str)
        .ok_or("launcher kind is missing")?;
    let launch_id = record
        .get("launch_id")
        .and_then(Value::as_str)
        .ok_or("launch ID is missing")?;
    match kind {
        "supervisor" => {
            if record["supervisor_origin"] == "host" {
                source.validate_script(
                    &crate::host_platform::config_dir()
                        .join("bin/safeyolo")
                        .canonicalize()?,
                )?;
                source.validate_path(&agent_dir(&agent.name).canonicalize()?)?;
                let log_path = agent_dir(&agent.name).join("coord-supervisor.log");
                let log = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(log_path)?;
                if !log.metadata()?.is_file() {
                    return Err("host supervisor log must be a regular file".into());
                }
                let mut command = tokio::process::Command::new(
                    crate::host_platform::config_dir().join("bin/safeyolo"),
                );
                command
                    .arg("--instance-dir")
                    .arg(crate::host_platform::config_dir())
                    .args(["agent", "entrypoint", &agent.name, launch_id])
                    .stdin(std::process::Stdio::null())
                    .stdout(log.try_clone()?)
                    .stderr(log);
                unsafe {
                    command.pre_exec(|| {
                        if libc::setsid() < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
                let child = command.spawn()?;
                let pid = i64::from(child.id().ok_or("host supervisor has no PID")?);
                update_launch(
                    &agent.name,
                    launch_id,
                    &serde_json::Map::from_iter([
                        ("guardian_pid".into(), pid.into()),
                        ("guardian_token".into(), process_token(pid).into()),
                    ]),
                )?;
                return Ok(());
            }
            let directory = agent_dir(&agent.name);
            let share = directory.join("config-share");
            let context =
                crate::guest_commands::read_state(&share.join("host-launch-context.json"))?.ok_or(
                    "host launch context is missing; stage this agent before starting its command",
                )?;
            let generation = context["generation"]
                .as_str()
                .ok_or("current-run generation is missing")?;
            crate::guest_commands::publish(
                &directory.join("home"),
                &share,
                &agent.name,
                record["command"]
                    .as_str()
                    .ok_or("guest command is missing")?,
                launch_id,
                generation,
            )?;
            update_launch(
                &agent.name,
                launch_id,
                &serde_json::Map::from_iter([("state".to_owned(), "managed".into())]),
            )?;
            Ok(())
        }
        "tmux-window" | "tmux-pane" | "script" | "manager" => {
            launch_script(agent, record, source).await
        }
        _ => Err(format!("unsupported agent launcher: {kind}").into()),
    }
}

pub(crate) fn validate_host_script(path: &std::path::Path) -> Result<(), Error> {
    PolicySource::Saved.validate_script(path)
}

/// Apply the existing writable-mount boundary to protected host state too.
pub(crate) fn validate_host_path(path: &std::path::Path) -> Result<(), Error> {
    PolicySource::Saved.validate_path(path)
}

fn validate_host_path_with_agents(path: &std::path::Path, agents: &[Agent]) -> Result<(), Error> {
    let path = path.canonicalize()?;
    for agent in agents {
        let directory = agent_dir(&agent.name);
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
        if let Some(context) = read_json(&context)? {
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

fn script_command(path: &std::path::Path, action: &str, record: &Value) -> tokio::process::Command {
    let field = |name| record.get(name).and_then(Value::as_str).unwrap_or("");
    let logs_dir = std::env::var_os("SAFEYOLO_LOGS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::var_os("XDG_STATE_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".local/state")
                })
                .join("safeyolo")
        });
    let mut command = tokio::process::Command::new(path);
    command
        .arg(action)
        .env("SAFEYOLO_CONFIG_DIR", crate::host_platform::config_dir())
        .env(
            "SAFEYOLO_NATIVE_CONFIG_PATH",
            crate::host_platform::config_path(),
        )
        .env("SAFEYOLO_LOGS_DIR", logs_dir)
        .env("SAFEYOLO_AGENT_NAME", field("name"))
        .env("SAFEYOLO_AGENT_ID", field("agent_id"))
        .env("SAFEYOLO_LAUNCH_ID", field("launch_id"))
        .env("SAFEYOLO_WORKSPACE", field("workspace"))
        .env("SAFEYOLO_LAUNCH_MODE", field("mode"))
        .env("SAFEYOLO_TMUX_SESSION", field("tmux_session"))
        .env(
            "SAFEYOLO_TMUX_SOCKET",
            if field("tmux_socket").is_empty() {
                crate::host_platform::config_dir()
                    .join("data/tmux.sock")
                    .to_string_lossy()
                    .into_owned()
            } else {
                field("tmux_socket").to_owned()
            },
        )
        .env("SAFEYOLO_LAUNCH_PANE", field("pane_id"))
        .env(
            "SAFEYOLO_AGENT_EXIT_CODE",
            record
                .get("exit_code")
                .filter(|value| !value.is_null())
                .map(Value::to_string)
                .unwrap_or_default(),
        )
        .env("SAFEYOLO_AGENT_EXIT_REASON", field("exit_reason"));
    command.env(
        "SAFEYOLO_EXECUTABLE",
        crate::host_platform::config_dir().join("bin/safeyolo"),
    );
    command.env(
        "SAFEYOLO_LAUNCHER_PRESETS",
        crate::host_platform::config_dir().join("assets/launchers"),
    );
    command
}

async fn launch_script(
    agent: &Agent,
    record: &Value,
    source: PolicySource<'_>,
) -> Result<(), Error> {
    let script = record
        .pointer("/launcher/script")
        .and_then(Value::as_str)
        .ok_or("launcher script missing")?;
    let path = std::path::Path::new(script).canonicalize()?;
    source.validate_script(&path)?;
    let output = script_command(&path, "launch", record)
        .stdin(std::process::Stdio::null())
        .output()
        .await?;
    if !output.status.success() {
        return Err(format!(
            "Host launcher failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    let launch_id = record["launch_id"].as_str().ok_or("launch ID missing")?;
    let result: Value = if output.stdout.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&output.stdout)?
    };
    if !result.is_object() {
        return Err("Host launch result must be a JSON object or empty".into());
    }
    let _lock = LaunchLock::acquire(&agent.name)?;
    let mut current = read_json(&launch_path(&agent.name))?.ok_or("current launch is missing")?;
    if current["launch_id"] != launch_id {
        return Err("launch changed during host launcher invocation".into());
    }
    for key in ["pane_id", "tmux_socket"] {
        if let Some(value) = result.get(key) {
            current[key] = value.clone();
        }
    }
    if current["state"] == "starting"
        && matches!(
            current.pointer("/launcher/kind").and_then(Value::as_str),
            Some("script" | "manager")
        )
        && !terminal_live(&current).await
    {
        current["state"] = "unknown".into();
    }
    write_json(&launch_path(&agent.name), &current)
}

pub async fn stop(agent: &Agent, setup_lock: Option<SetupLock>) -> Result<Value, Error> {
    stop_authorized(agent, setup_lock, &|| Ok(()), PolicySource::Saved).await
}

pub(crate) async fn stop_authorized(
    agent: &Agent,
    setup_lock: Option<SetupLock>,
    check: &(dyn Fn() -> Result<(), Error> + Send + Sync),
    source: PolicySource<'_>,
) -> Result<Value, Error> {
    source.agent(agent)?;
    let directory = agent_dir(&agent.name);
    let _lock = match setup_lock {
        Some(lock) => lock,
        None => {
            tokio::task::spawn_blocking(move || SetupLock::acquire_in(&directory, None)).await??
        }
    };
    let current = source.agent(agent)?;
    stop_locked(&current, check, source).await
}

async fn stop_locked(
    agent: &Agent,
    check: &(dyn Fn() -> Result<(), Error> + Send + Sync),
    source: PolicySource<'_>,
) -> Result<Value, Error> {
    let observed = crate::host_runs::observe(&agent.name).await;
    if observed["runtime_state"] != "stopped" || observed["backend"].is_object() {
        crate::host_platform::check_stop_sandbox(&agent.name).await?;
    }
    check()?;
    scheduled::stopping(agent)?;
    if let Some(mut run) = crate::host_runs::read(&agent.name)?
        && run["agent_id"] == agent.id
        && matches!(run["state"].as_str(), Some("starting" | "running"))
    {
        run["state"] = "stopping".into();
        crate::host_runs::save(&agent.name, &run)?;
    }
    let command_warning = if let Some(wait) = scheduled::mandatory_command_wait(agent)? {
        // A launcher failure or a non-cooperating command cannot veto a
        // configured cutoff. Share the existing command-termination interval.
        match tokio::time::timeout(wait, async {
            let supervisor = stop_supervisor(&agent.name).await;
            let launcher = stop_launcher(agent, source).await;
            supervisor.and(launcher)
        })
        .await
        {
            Ok(result) => result.err().map(|error| error.to_string()),
            Err(_) => Some(
                "command stop interval expired; continuing verified backend termination".into(),
            ),
        }
    } else {
        let warning = stop_supervisor(&agent.name)
            .await
            .err()
            .map(|error| error.to_string());
        stop_launcher(agent, source).await?;
        warning
    };
    let observed = crate::host_runs::observe(&agent.name).await;
    if observed["runtime_state"] != "stopped" || observed["backend"].is_object() {
        crate::host_platform::stop_sandbox(&agent.name).await?;
    }
    #[cfg(target_os = "linux")]
    crate::linux_host::shares::cleanup_stopped(&agent.name).await?;
    if let Some(mut run) = crate::host_runs::read(&agent.name)? {
        run["state"] = "stopped".into();
        crate::host_runs::save(&agent.name, &run)?;
    }
    sync_agent_listeners(Some((&agent.name, None)), source).await?;
    crate::host_events::write(
        &agent.name,
        "agent.stopped",
        "agent",
        format!("Agent {} stopped by user", agent.name),
        None,
        json!({"reason":"user_request"}),
    );
    let mut result = runtime(agent).await?;
    if result["runtime_state"] == "stopped" {
        let capture_cleanup = (|| {
            let context = crate::guest_commands::read_state(
                &agent_dir(&agent.name).join("config-share/host-launch-context.json"),
            )?;
            if let Some(context) = context {
                crate::kernel_vmcore::release_unused(&context)?;
            }
            Ok::<_, Error>(())
        })();
        if let Err(error) = capture_cleanup {
            result["vmcore_storage_warning"] = json!(format!(
                "VM stopped; unused capture storage was retained: {error}"
            ));
        }
    }
    if let Some(warning) = command_warning {
        result["command_stop_warning"] = warning.into();
    }
    scheduled::stopped(agent, &result)?;
    result["lifecycle"] = scheduled::observation(
        &crate::host_platform::config_dir(),
        agent,
        &result["runtime_state"],
    );
    Ok(result)
}

/// Restart the saved coding harness while preserving its sandbox generation.
/// A launch that cannot be proved stopped is never replaced speculatively.
pub(crate) async fn restart_harness(
    agent: &Agent,
    setup_lock: SetupLock,
    check: impl Fn() -> Result<(), Error> + Send + Sync,
    source: PolicySource<'_>,
) -> Result<Value, Error> {
    let current = source.agent(agent)?;
    let record = read_json(&launch_path(&agent.name))?.ok_or("no recorded harness to restart")?;
    let sandbox = crate::host_runs::observe(&agent.name).await;
    if record["agent_id"] != current.id || sandbox["exec"] != true {
        return Err("harness or guest ownership is unverified".into());
    }
    check()?;
    if record["launcher"]["kind"] == "supervisor" {
        stop_supervisor(&agent.name).await?;
    } else {
        let generation = sandbox["run_id"]
            .as_str()
            .ok_or("sandbox generation unavailable")?;
        let launch = record["launch_id"]
            .as_str()
            .ok_or("launch identity unavailable")?;
        let command = format!(
            "/safeyolo/safeyolo-guest observe stop {} {}",
            shell_quote(generation),
            shell_quote(launch)
        );
        let output = crate::host_platform::guest_command_output_authorized(
            &agent.name,
            &command,
            std::time::Duration::from_secs(15),
            &mut || check(),
        )
        .await?;
        if !output.status.success() || output.stdout != b"stopped\n" {
            return Err(
                "guest harness termination is unverified; sandbox and launch were preserved".into(),
            );
        }
    }
    check()?;
    // A terminal wrapper may need time to reap the guest command and run its
    // saved exit hooks. Do not replace a live or changed launch record.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let observed = runtime(&current).await?;
        if observed["run_id"] != sandbox["run_id"] || observed["launch_id"] != record["launch_id"] {
            return Err("harness or sandbox changed during restart".into());
        }
        if matches!(
            observed["agent_state"].as_str(),
            Some("stopped" | "exited" | "failed")
        ) {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("harness exit is unverified; no replacement was started".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    start_authorized(
        &current,
        "start",
        Some(setup_lock),
        None,
        false,
        &check,
        source,
    )
    .await
}

fn clear_stopped_command_state(name: &str) -> Result<(), Error> {
    // Fresh boot and cleanup reach this only after proving the old backend
    // stopped. Its previous command/launch must not describe the new run.
    for relative in [
        "current-launch.json",
        "home/.safeyolo-command-supervisor.json",
        "home/.safeyolo-command-supervisor.stop",
        "config-share/command-supervisor-enabled",
    ] {
        match std::fs::remove_file(agent_dir(name).join(relative)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

async fn cleanup(agent: &Agent) -> Result<Value, Error> {
    stop(agent, None).await?;
    let directory = agent_dir(&agent.name);
    let lock_directory = directory.clone();
    let _lock =
        tokio::task::spawn_blocking(move || SetupLock::acquire_in(&lock_directory, None)).await??;
    let current = crate::host_agents::refresh(agent)?;
    cleanup_stopped(&current).await
}

/// The caller retains the setup lock until cleanup and any saved deletion finish.
async fn cleanup_stopped(agent: &Agent) -> Result<Value, Error> {
    let current = crate::host_agents::refresh(agent)?;
    let agent = &current;
    let directory = agent_dir(&agent.name);
    if crate::host_runs::observe(&agent.name).await["runtime_state"] != "stopped" {
        return Err("backend is not proven stopped; its state was preserved".into());
    }
    #[cfg(target_os = "macos")]
    crate::host_platform::remove_stopped_vz_sockets(&agent.name)?;
    if let Some(record) = read_json(&launch_path(&agent.name))?
        && process_matches(&record, "runner_pid", "runner_token")
    {
        return Err(
            "coding-agent exit hooks are still finishing; retry agent cleanup after they finish"
                .into(),
        );
    }
    clear_stopped_command_state(&agent.name)?;
    for file in [
        "runtime.json",
        "userns.pid",
        "container.pid",
        "vm.pid",
        "vm.token",
    ] {
        match std::fs::remove_file(directory.join(file)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    runtime(agent).await
}

/// Local operator path; support lifecycle authority does not include retirement.
pub(crate) async fn retire(selected: &Agent, apply: bool) -> Result<Value, Error> {
    remove_agent(selected, apply, true, true).await
}

pub(crate) async fn remove(selected: &Agent, apply: bool, keep_home: bool) -> Result<Value, Error> {
    remove_agent(selected, apply, keep_home, false).await
}

async fn remove_agent(
    selected: &Agent,
    apply: bool,
    keep_home: bool,
    legacy: bool,
) -> Result<Value, Error> {
    let directory = agent_dir(&selected.name);
    let _setup =
        tokio::task::spawn_blocking(move || SetupLock::acquire_in(&directory, None)).await??;
    let agent = crate::host_agents::refresh(selected)?;
    if !legacy
        && (agent.folder != selected.folder
            || agent.mounts != selected.mounts
            || agent.disks != selected.disks)
    {
        return Err("The agent's project folder, mounts, or block disks changed. Run agent remove again to review the current settings.".into());
    }
    let verb = if legacy { "retire" } else { "remove" };
    let home = agent_dir(&agent.name).join("home");
    let disks_dir = agent_dir(&agent.name).join("disks");
    let has_disks = !agent.disks.is_empty() || std::fs::symlink_metadata(&disks_dir).is_ok();
    let effects = match (keep_home, has_disks) {
        (true, true) => {
            "Stop the agent, clean up its runtime, and remove its saved definition. Keep its private home, block disk images, project folder, and extra mount sources."
        }
        (true, false) => {
            "Stop the agent, clean up its runtime, and remove its saved definition. Keep its private home, project folder, and extra mount sources."
        }
        (false, true) => {
            "Stop the agent, clean up its runtime, and remove its saved definition, private home, and block disk images. Keep its project folder and extra mount sources."
        }
        (false, false) => {
            "Stop the agent, clean up its runtime, and remove its saved definition and private home. Keep its project folder and extra mount sources."
        }
    };
    let mut result = json!({"ok":true,"operation":verb,"root":crate::host_platform::config_dir(),
        "agent":agent.name,"agent_id":agent.id,"retirement_state":"preview",
        "definition_removed":false,"home_retained":true,"home":home,"disks_retained":true,"disks":disks_dir,"has_block_disks":has_disks,"keep_home_requested":keep_home,
        "workspace_retained":agent.folder,"saved_mount_sources_retained":agent.mounts.iter().map(|spec| spec.split(':').next().unwrap_or(spec)).collect::<Vec<_>>(),
        "effects":effects,
        "retained_references":crate::host_agents::retained_references(&agent),
        "apply_command":["safeyolo","--instance-dir",crate::host_platform::config_dir().to_string_lossy().as_ref(),"agent",verb,agent.name.as_str(),"--yes"]});
    if keep_home && !legacy {
        result["apply_command"]
            .as_array_mut()
            .unwrap()
            .push("--keep-home".into());
    }
    if !legacy {
        result
            .as_object_mut()
            .unwrap()
            .shift_remove("retirement_state");
        result["state"] = "preview".into();
    }
    // Existing delegation validation can refuse removal. Disclose it before
    // stopping and revalidate the fresh document after stop/cleanup waits.
    let preflight = async {
        let policy = crate::host_agents::RemovalPolicy::acquire().await?;
        if !keep_home {
            let agents = policy.agents()?;
            private_directory_removable(&home, "private home", &agents)?;
            private_directory_removable(&disks_dir, "block disk directory", &agents)?;
        }
        policy.remove_definition(&agent, false)
    };
    if let Err(error) = preflight.await {
        result["ok"] = false.into();
        result["error"] = error.to_string().into();
        result["failed_stage"] = "preflight".into();
        return Ok(result);
    }
    if !apply {
        return Ok(result);
    }
    let stopped = match stop_locked(&agent, &|| Ok(()), PolicySource::Saved).await {
        Ok(stopped) => stopped,
        Err(error) => return Ok(retirement_failure(result, &agent, "stop", error).await),
    };
    result["stop_result"] = stopped;
    if let Err(error) = cleanup_stopped(&agent).await {
        return Ok(retirement_failure(result, &agent, "cleanup", error).await);
    }
    result["cleanup_completed"] = true.into();
    let policy = match crate::host_agents::RemovalPolicy::acquire().await {
        Ok(policy) => policy,
        Err(error) => return Ok(retirement_failure(result, &agent, "saved_removal", error).await),
    };
    if !keep_home
        && let Err(error) = policy
            .agents()
            .and_then(|agents| {
                private_directory_removable(&home, "private home", &agents)?;
                private_directory_removable(&disks_dir, "block disk directory", &agents)
            })
    {
        drop(policy);
        return Ok(retirement_failure(result, &agent, "home_preflight", error).await);
    }
    if let Err(error) = policy.remove_definition(&agent, true) {
        drop(policy);
        return Ok(retirement_failure(result, &agent, "saved_removal", error).await);
    }
    result["definition_removed"] = true.into();
    if !keep_home {
        // A saved edit can use this directory as its project or mount source.
        // Keep the policy lock until the disappearing paths cannot be saved.
        let path = home.clone();
        let disks_path = disks_dir.clone();
        let removed = tokio::task::spawn_blocking(move || {
            let _policy = policy;
            match std::fs::remove_dir_all(&path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
                Ok(()) => {}
            }
            match std::fs::symlink_metadata(&disks_path) {
                Ok(meta) if meta.file_type().is_dir() => std::fs::remove_dir_all(&disks_path),
                Ok(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "agent disks path is not a directory",
                )),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error),
            }
        })
        .await;
        let removed = removed
            .map_err(Error::from)
            .and_then(|result| result.map_err(Error::from));
        if let Err(error) = removed {
            let mut failed = retirement_failure(result, &agent, "home_removal", error).await;
            failed["home_retained"] = Value::Null;
            failed["disks_retained"] = Value::Null;
            failed["recovery"] = format!(
                "The saved definition was removed. Inspect {} and {} for remaining private files.",
                home.display(),
                disks_dir.display()
            )
            .into();
            return Ok(failed);
        }
        result["home_retained"] = false.into();
        result["disks_retained"] = false.into();
    }
    if legacy {
        result["retirement_state"] = "retired".into();
    } else {
        result["state"] = "removed".into();
    }
    result["runtime_state"] = "stopped".into();
    Ok(result)
}

fn private_directory_removable(
    directory: &std::path::Path,
    description: &str,
    agents: &[Agent],
) -> Result<(), Error> {
    match std::fs::symlink_metadata(directory) {
        Ok(metadata) if !metadata.is_dir() => {
            return Err(
                format!("The {description} is not a directory. Inspect it or use --keep-home.")
                    .into(),
            );
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    }
    let directory = directory.canonicalize()?;
    for selected in agents {
        for path in selected.folder.iter().map(String::as_str).chain(
            selected
                .mounts
                .iter()
                .map(|mount| mount.split(':').next().unwrap_or(mount)),
        ) {
            let resolved =
                crate::native_config::resolve_protected_directory(std::path::Path::new(path))?;
            if resolved.starts_with(&directory) {
                return Err(format!(
                    "{} is inside this {description}. Use --keep-home to preserve it.",
                    resolved.display()
                )
                .into());
            }
        }
        // A VM dump directory can also point into another agent's private storage.
        if let Some(dump_directory) = &selected.vmcore_directory
            && crate::native_config::resolve_protected_directory(std::path::Path::new(dump_directory))?
                .starts_with(&directory)
        {
            return Err(format!("A guest crash dump directory is inside this {description}. Use --keep-home to preserve it.").into());
        }
    }
    Ok(())
}

async fn retirement_failure(mut result: Value, agent: &Agent, stage: &str, error: Error) -> Value {
    result["ok"] = false.into();
    if result["operation"] == "retire" {
        result["retirement_state"] = "incomplete".into();
    } else {
        result["state"] = "incomplete".into();
    }
    result["failed_stage"] = stage.into();
    result["error"] = error.to_string().into();
    result["runtime_state"] = crate::host_runs::observe(&agent.name).await["runtime_state"].clone();
    // Publication can succeed before a final directory sync fails. Reconcile
    // the saved definition instead of claiming that every write error retained it.
    result["saved_definition"] = match crate::host_agents::list() {
        Ok(agents) => match agents.iter().find(|current| current.name == agent.name) {
            Some(current) => json!({"state":"present","agent_id":current.id}),
            None => json!({"state":"absent"}),
        },
        Err(error) => json!({"state":"unknown","error":error.to_string()}),
    };
    result["definition_removed"] = match result["saved_definition"]["state"].as_str() {
        Some("absent") => true.into(),
        Some("present") => false.into(),
        _ => Value::Null,
    };
    let verb = result["operation"].as_str().unwrap_or("remove");
    result["recovery"] = format!("Inspect agent status {} and the saved definition at this root. Resolve the reported {stage} failure before retrying agent {verb} {}. If the definition is already absent, verify policy-file durability.", agent.name, agent.name).into();
    result
}

async fn stop_supervisor(name: &str) -> Result<(), Error> {
    if let Some(record) = read_json(&launch_path(name))?
        && record["supervisor_origin"] == "host"
    {
        return crate::coord_supervisor::host::stop(name, &record).await;
    }
    let marker = agent_dir(name).join("config-share/command-supervisor-enabled");
    match std::fs::remove_file(marker) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let Some(state) = supervisor_state(name)? else {
        return Ok(());
    };
    let id = state["supervision_id"]
        .as_str()
        .ok_or("command supervisor ownership is unverified")?;
    crate::guest_commands::request_stop(
        &agent_dir(name).join("home"),
        &agent_dir(name).join("config-share"),
        id,
    )?;
    // Give the native supervisor its existing ten-second command termination
    // interval before the host stops PID 1. A fence alone does not prove exit.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        let current = supervisor_state(name)?
            .ok_or("command supervisor state disappeared; completion is unverified")?;
        if current["supervision_id"] != id {
            return Err(
                "command supervisor ownership changed; replacement work was left intact".into(),
            );
        }
        if matches!(
            current["state"].as_str(),
            Some("stopped" | "failed" | "exited")
        ) && current["command_pid"].is_null()
            && current["command_start_token"].is_null()
        {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(
                "command supervisor stop deadline expired; completion is unverified".into(),
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

async fn stop_launcher(agent: &Agent, source: PolicySource<'_>) -> Result<(), Error> {
    let Some(mut record) = read_json(&launch_path(&agent.name))? else {
        return Ok(());
    };
    if record.get("agent_id").and_then(Value::as_str) != Some(&agent.id) {
        return Err("Stored launcher identity does not match agent".into());
    }
    let state = record
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    if !matches!(state, "exited" | "failed" | "stopped" | "stopping") {
        let launch_id = record
            .get("launch_id")
            .and_then(Value::as_str)
            .ok_or("stored launch ID is missing")?;
        update_launch(
            &agent.name,
            launch_id,
            &serde_json::Map::from_iter([("state".to_owned(), "stopping".into())]),
        )?;
        record["state"] = "stopping".into();
    }
    let kind = record
        .pointer("/launcher/kind")
        .and_then(Value::as_str)
        .unwrap_or("");
    if matches!(kind, "script" | "manager") {
        let path = record
            .pointer("/launcher/script")
            .and_then(Value::as_str)
            .ok_or("host launcher path missing")?;
        let path = std::path::Path::new(path).canonicalize()?;
        source.validate_script(&path)?;
        let status = script_command(&path, "stop", &record)
            .kill_on_drop(true)
            .status()
            .await?;
        if !status.success() {
            return Err("Host launcher stop failed".into());
        }
    } else if process_matches(&record, "pid", "process_token")
        && let Some(pid) = record.get("pid").and_then(Value::as_i64)
        && let Ok(pid) = i32::try_from(pid)
    {
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn effective_cpus_use_the_helper_count_instead_of_the_saved_request() {
        let temp = tempfile::tempdir().unwrap();
        crate::host_platform::in_instance(temp.path().to_owned(), async {
            let agent = crate::host_agents::configure(
                "marker",
                &[
                    ("cpus".into(), "1024".into()),
                    ("folder".into(), temp.path().to_string_lossy().into_owned()),
                ],
                true,
                None,
            )
            .await
            .unwrap();
            write_json(
                &agent_dir(&agent.name).join("config-share/host-launch-context.json"),
                &json!({"generation":"cpu-run","cpus":1024,"memory_mb":4096}),
            )
            .unwrap();
            for cpus in [json!(8), Value::Null] {
                let observed = runtime_observation(
                    &agent,
                    json!({"runtime_state":"running","run_id":"cpu-run","exec":false,
                        "backend":{"vm":{"cpus":cpus}}}),
                    &Err("offline test".into()),
                )
                .await
                .unwrap();
                assert_eq!(observed["effective_configuration"]["cpus"], cpus);
                assert_eq!(observed["next_start_configuration"]["cpus"], 1024);
            }
        })
        .await;
    }

    #[tokio::test]
    async fn inventory_observes_current_receipts_and_isolates_a_broken_agent() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        std::fs::create_dir(root.join("data")).unwrap();
        std::fs::write(root.join("data/instance_id"), "sy-inventory-test").unwrap();
        std::fs::write(root.join("config.toml"), "").unwrap();
        std::fs::write(root.join("policy.toml"),
            "[agents.alice]\nagent_id='ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'\n[agents.bob]\nagent_id='ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'\n").unwrap();
        crate::host_platform::in_instance(root.to_owned(), async {
            crate::coord_rooms::bootstrap(root).unwrap();
            let conn = crate::coord_rooms::open(root).unwrap();
            let agents = crate::host_agents::list().unwrap();
            let mut inventory = Inventory::new();
            assert!(inventory.observe(&agents[0]).await.unwrap()["lifecycle"].is_null());
            conn.execute(
                "INSERT INTO coord_lifecycle(agent_id,document_json) VALUES(?1,'{'),(?2,'{}')",
                [&agents[0].id, &agents[1].id],
            )
            .unwrap();
            assert_eq!(
                inventory.observe(&agents[0]).await.unwrap()["lifecycle"]["state"],
                "unavailable"
            );
            let healthy = inventory.observe(&agents[1]).await.unwrap();
            assert_eq!(healthy["agent_id"], agents[1].id);
            assert_eq!(healthy["lifecycle"]["receipt"], serde_json::json!({}));
        })
        .await;
    }

    #[tokio::test]
    async fn first_use_attachment_survives_title_failure_but_refuses_wrong_or_dead_launches() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir(root.join("bin")).unwrap();
        let tmux = root.join("bin/tmux");
        std::fs::write(&tmux, format!("#!/bin/sh\ncase \"$3\" in\nshow-options) printf launch;;\ndisplay-message) case \"$*\" in *'#{{pane_dead}}'*) if [ -e {root}/dead ]; then printf 1; else printf 0; fi;; *) echo 'invoking window unavailable' >&2; exit 1;; esac;;\nattach-session|switch-client) echo attached >> {root}/attached;;\n*) exit 7;;\nesac\n", root=shell_quote(&root.to_string_lossy()))).unwrap();
        std::fs::set_permissions(&tmux, std::fs::Permissions::from_mode(0o755)).unwrap();
        crate::host_platform::in_instance(root.to_owned(), async {
            let mut record = json!({"tmux_socket":"owned-socket","pane_id":"%1","launch_id":"launch","name":"demo"});
            assert_eq!(attach_pane(&record).await.unwrap(), 0);
            assert_eq!(std::fs::read_to_string(root.join("attached")).unwrap(), "attached\n");
            record["launch_id"] = json!("another-launch");
            assert!(attach_pane(&record).await.unwrap_err().to_string().contains("another launch"));
            record["launch_id"] = json!("launch");
            std::fs::write(root.join("dead"), "").unwrap();
            assert!(attach_pane(&record).await.unwrap_err().to_string().contains("terminal has exited"));
            assert_eq!(std::fs::read_to_string(root.join("attached")).unwrap(), "attached\n");
        }).await;
    }

    #[tokio::test]
    #[ignore = "requires the installed tmux executable; run explicitly for terminal identity changes"]
    async fn real_tmux_keeps_agent_names_after_reuse_and_shell_titles_without_renaming_user_windows()
     {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir(root.join("bin")).unwrap();
        std::os::unix::fs::symlink("/usr/bin/tmux", root.join("bin/tmux")).unwrap();
        crate::host_platform::in_instance(root.to_owned(), async {
            let socket = root.join("tmux.sock");
            let socket = socket.to_str().unwrap();
            async fn tmux(socket: &str, args: &[&str]) -> String {
                let output = tmux_command()
                    .args(["-S", socket])
                    .args(args)
                    .output()
                    .await
                    .unwrap();
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                String::from_utf8(output.stdout).unwrap().trim().to_owned()
            }
            // Own an isolated server and ensure panic teardown cannot touch a
            // user's tmux server or leave this fixture running.
            struct Server<'a>(&'a str);
            impl Drop for Server<'_> {
                fn drop(&mut self) {
                    let _ = std::process::Command::new("/usr/bin/tmux")
                        .args(["-S", self.0, "kill-server"])
                        .status();
                }
            }
            let alice = tmux(
                socket,
                &[
                    "-f",
                    "/dev/null",
                    "new-session",
                    "-d",
                    "-P",
                    "-F",
                    "#{pane_id}",
                    "-s",
                    "agents",
                    "-n",
                    "alice",
                    "/bin/sh",
                ],
            )
            .await;
            let _server = Server(socket);
            let bob = tmux(
                socket,
                &[
                    "new-window",
                    "-d",
                    "-P",
                    "-F",
                    "#{pane_id}",
                    "-t",
                    "agents",
                    "-n",
                    "bob",
                    "/bin/sh",
                ],
            )
            .await;
            for (pane, name) in [(&alice, "alice"), (&bob, "bob")] {
                name_terminal(socket, pane, name, true).await.unwrap();
                tmux(
                    socket,
                    &[
                        "send-keys",
                        "-t",
                        pane,
                        r"printf '\033kforeign-title\033\\'",
                        "Enter",
                    ],
                )
                .await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            for (pane, name) in [(&alice, "alice"), (&bob, "bob")] {
                name_terminal(socket, pane, name, true).await.unwrap();
                assert_eq!(
                    tmux(
                        socket,
                        &["display-message", "-p", "-t", pane, "#{window_name}"]
                    )
                    .await,
                    name
                );
            }
            tmux(socket, &["rename-window", "-t", &alice, "operator-notes"]).await;
            name_terminal(socket, &alice, "alice", true).await.unwrap();
            assert_eq!(
                tmux(
                    socket,
                    &["display-message", "-p", "-t", &alice, "#{window_name}"]
                )
                .await,
                "operator-notes"
            );
            assert_eq!(
                tmux(
                    socket,
                    &["display-message", "-p", "-t", &bob, "#{window_name}"]
                )
                .await,
                "bob"
            );
        })
        .await;
    }

    #[tokio::test]
    async fn listener_reconciliation_writes_only_changes_and_returns_the_published_config() {
        use std::os::unix::fs::MetadataExt;
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(temp.path().join("data")).unwrap();
        let path = temp.path().join("config.toml");
        std::fs::write(&path, "listeners = []\n[trace]\nttl_s = 12\n").unwrap();
        crate::host_platform::in_instance(temp.path().to_owned(), async {
            let original = std::fs::read(&path).unwrap();
            let before = std::fs::metadata(&path).unwrap();
            let config = sync_agent_listener_config(None, PolicySource::Saved)
                .await
                .unwrap()
                .unwrap();
            assert!(config.listeners.is_empty());
            assert!(config.reload_id.is_none());
            assert_eq!(std::fs::metadata(&path).unwrap().ino(), before.ino());
            assert_eq!(std::fs::read(&path).unwrap(), original);
            let changed =
                sync_agent_listener_config(Some(("alice", Some("10.0.0.2"))), PolicySource::Saved)
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(changed.listeners.len(), 1);
            assert!(changed.reload_id.is_some());
            let published = std::fs::read(&path).unwrap();
            let before = std::fs::metadata(&path).unwrap();
            let repeated =
                sync_agent_listener_config(Some(("alice", Some("10.0.0.2"))), PolicySource::Saved)
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(repeated.reload_id, changed.reload_id);
            assert_eq!(std::fs::metadata(&path).unwrap().ino(), before.ino());
            assert_eq!(std::fs::read(&path).unwrap(), published);
            assert_eq!(
                crate::native_config::read(&path).unwrap().reload_id,
                repeated.reload_id
            );
            let removed = sync_agent_listener_config(Some(("alice", None)), PolicySource::Saved)
                .await
                .unwrap()
                .unwrap();
            assert!(removed.listeners.is_empty());
            assert_ne!(removed.reload_id, repeated.reload_id);
            assert_eq!(
                crate::native_config::host_settings().unwrap().trace.ttl_s,
                12
            );
        })
        .await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_prebackend_failure_allows_retry_but_preserves_uncertain_start() {
        use std::os::unix::fs::PermissionsExt;
        const TEST: &str = "host_lifecycle::tests::linux_prebackend_failure_allows_retry_but_preserves_uncertain_start";
        let Some(root) = std::env::var_os("SAFEYOLO_TEST_PREBACKEND_ROOT") else {
            // These small staging inputs need a filesystem that represents
            // subordinate ownership. Keep build outputs on disk separately.
            let temp = tempfile::Builder::new()
                .prefix("safeyolo-prebackend-")
                .tempdir_in("/tmp")
                .unwrap();
            std::fs::create_dir(temp.path().join("bin")).unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture"])
                .env("SAFEYOLO_TEST_PREBACKEND_ROOT", temp.path())
                .env("SAFEYOLO_TEST_FAILED_START_LAUNCH", "direct")
                .env("SAFEYOLO_RUNSC_ROOT", temp.path().join("run"))
                .env(
                    "PATH",
                    format!(
                        "{}:/usr/local/bin:/usr/bin:/bin",
                        temp.path().join("bin").display()
                    ),
                )
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        };
        let root = PathBuf::from(root);
        crate::host_platform::guest_command_test_run::install_runtime(&root, "#!/bin/sh\nexit 2\n");
        crate::host_platform::in_instance(root.clone(), async {
            let agent = crate::host_agents::configure(
                "retry",
                &[("folder".into(), root.to_string_lossy().into_owned())],
                true,
                None,
            )
            .await
            .unwrap();
            let directory = agent_dir(&agent.name);
            let inputs = root.join("share");
            let tree = inputs.join("rootfs-tree");
            for path in [
                "etc",
                "workspace",
                "safeyolo",
                "safeyolo-status",
                "home/agent",
                "usr/local/share/ca-certificates",
            ] {
                std::fs::create_dir_all(tree.join(path)).unwrap();
            }
            std::fs::write(
                tree.join("usr/local/share/ca-certificates/safeyolo.crt"),
                "",
            )
            .unwrap();
            let mapping = crate::linux_host::selected_mapping().unwrap();
            std::fs::set_permissions(&tree, std::fs::Permissions::from_mode(0o777)).unwrap();
            assert!(
                std::process::Command::new("sudo")
                    .args(["-n", "chown"])
                    .arg(format!("{}:{}", mapping.uid_base, mapping.gid_base))
                    .arg(&tree)
                    .status()
                    .unwrap()
                    .success()
            );
            std::fs::create_dir_all(root.join("assets/guest")).unwrap();
            for name in [
                "guest-init",
                "guest-init-static",
                "guest-init-per-run",
                "guest-proxy-forwarder",
                "guest-shell-bridge",
                "guest-desktop",
                "safeyolo-guest",
            ] {
                std::fs::write(
                    root.join("assets/guest").join(name),
                    b"\x7fELF0000000000000000",
                )
                .unwrap();
            }
            std::fs::create_dir_all(root.join("assets/skills/safeyolo")).unwrap();
            std::fs::write(root.join("assets/skills/safeyolo/SKILL.md"), "fixture").unwrap();
            let sudo_source = root.join("assets/guest/guest-sudo");
            std::fs::write(&sudo_source, "selected guest sudo\n").unwrap();
            std::fs::set_permissions(&sudo_source, std::fs::Permissions::from_mode(0o555)).unwrap();
            std::fs::create_dir_all(root.join("certs")).unwrap();
            std::fs::write(root.join("certs/mitmproxy-ca-cert.pem"), "fixture CA").unwrap();
            let peer = json!({"agent_id":"peer", "socket_path":root.join("peer.sock")});
            std::fs::write(
                root.join("config.toml"),
                toml::to_string(&json!({"listeners":[peer.clone()]})).unwrap(),
            )
            .unwrap();
            let script = |name: &str, text: &str| {
                let path = root.join("bin").join(name);
                std::fs::write(&path, text).unwrap();
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
            };
            script(
                "setfacl",
                "#!/bin/sh\necho 'fixture ACL unsupported' >&2\nexit 17\n",
            );
            // This boundary witness creates no guest. After ACL repair it
            // reaches a controlled namespace-launch failure, which must stay
            // unknown even though it has no backend/holder token.
            script(
                "unshare",
                &format!(
                    "#!/bin/sh\nprintf attempted > '{}'\nexit 17\n",
                    root.join("namespace-attempted").display()
                ),
            );
            std::fs::create_dir_all(directory.join("home")).unwrap();
            std::fs::write(directory.join("home/keep"), "saved home").unwrap();
            crate::host_agents::reserve_network_slot(&agent.name).unwrap();
            let policy = std::fs::read(root.join("policy.toml")).unwrap();
            let home = directory.join("home");
            let share = directory.join("config-share");
            std::fs::create_dir_all(&share).unwrap();
            let sudo = share.join("guest-sudo");
            std::fs::write(&sudo, "previous guest sudo\n").unwrap();
            std::fs::set_permissions(&sudo, std::fs::Permissions::from_mode(0o555)).unwrap();
            assert_eq!(
                OpenOptions::new()
                    .write(true)
                    .open(&sudo)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::PermissionDenied
            );
            let mut previous_sudo = File::open(&sudo).unwrap();
            for name in [".safeyolo-command", ".safeyolo-interactive-command"] {
                std::fs::write(home.join(name), "#!/bin/sh\nexec marker\n").unwrap();
                std::fs::set_permissions(home.join(name), std::fs::Permissions::from_mode(0o755))
                    .unwrap();
            }
            let old_run_id = "0".repeat(32);
            crate::host_boot::stage(&agent, "10.200.0.1", &old_run_id)
                .await
                .unwrap();
            assert_eq!(
                std::fs::read(&sudo).unwrap(),
                std::fs::read(&sudo_source).unwrap()
            );
            let info = std::fs::metadata(&sudo).unwrap();
            assert_eq!(info.uid(), unsafe { libc::geteuid() });
            assert_eq!(info.gid(), std::fs::metadata(&share).unwrap().gid());
            assert_eq!(info.permissions().mode() & 0o7777, 0o555);
            use std::io::Read;
            let mut previous_bytes = String::new();
            previous_sudo.read_to_string(&mut previous_bytes).unwrap();
            assert_eq!(previous_bytes, "previous guest sudo\n");
            assert_eq!(
                previous_sudo.metadata().unwrap().permissions().mode() & 0o7777,
                0o555
            );
            let mut holder = tokio::process::Command::new("/bin/sleep")
                .arg("30")
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let holder_pid = holder.id().unwrap();
            let holder_token = process_token(i64::from(holder_pid)).unwrap();
            holder.kill().await.unwrap();
            holder.wait().await.unwrap();
            let stopped = json!({"name":agent.name,"agent_id":agent.id,"run_id":old_run_id,
                "ip":"10.200.0.1","state":"stopped","holder_pid":holder_pid,"holder_token":holder_token});
            crate::host_runs::save(&agent.name, &stopped).unwrap();
            let context = std::fs::read(share.join("host-launch-context.json")).unwrap();
            let identities = [".safeyolo-command", ".safeyolo-interactive-command"].map(|name| {
                crate::guest_commands::payload_identity(&home.join(format!("{name}.payload")))
                    .unwrap()
            });
            // A real write failure late in host staging must not select a new
            // generation or disturb the stopped run's wrapped commands.
            std::fs::remove_file(share.join("network.env")).unwrap();
            std::fs::create_dir(share.join("network.env")).unwrap();
            let error = start(&agent, "sandbox-start", None, None, false)
                .await
                .unwrap_err();
            assert_eq!(
                error
                    .downcast_ref::<std::io::Error>()
                    .unwrap()
                    .raw_os_error(),
                Some(libc::EISDIR)
            );
            assert_eq!(
                std::fs::read(share.join("host-launch-context.json")).unwrap(),
                context
            );
            assert_eq!(crate::host_runs::read(&agent.name).unwrap(), Some(stopped));
            assert_eq!(runtime(&agent).await.unwrap()["runtime_state"], "stopped");
            assert!(!root.join("namespace-attempted").exists());
            assert!(directory.join("last-start-failure.json").is_file());
            for (name, identity) in [".safeyolo-command", ".safeyolo-interactive-command"]
                .iter()
                .zip(&identities)
            {
                assert_eq!(
                    std::fs::read(home.join(name)).unwrap(),
                    crate::guest_commands::WRAPPER
                );
                assert_eq!(
                    &crate::guest_commands::payload_identity(&home.join(format!("{name}.payload")))
                        .unwrap(),
                    identity
                );
            }
            std::fs::remove_dir(share.join("network.env")).unwrap();
            let error = start(&agent, "sandbox-start", None, None, false)
                .await
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("setfacl failed on runsc state directory"),
                "{error}"
            );
            assert!(error.contains("fixture ACL unsupported"), "{error}");
            assert!(!root.join("namespace-attempted").exists());
            assert!(crate::host_runs::read(&agent.name).unwrap().is_none());
            assert_eq!(runtime(&agent).await.unwrap()["runtime_state"], "stopped");
            assert_eq!(
                serde_json::to_value(
                    crate::native_config::read(&crate::host_platform::config_path())
                        .unwrap()
                        .listeners
                )
                .unwrap(),
                json!([peer])
            );
            let first = read_json(&directory.join("last-start-failure.json"))
                .unwrap()
                .unwrap();
            let first_context = read_json(&directory.join("config-share/host-launch-context.json"))
                .unwrap()
                .unwrap();
            assert_eq!(first_context["agent_id"], agent.id);
            assert_ne!(first_context["generation"], old_run_id);
            for (name, identity) in [".safeyolo-command", ".safeyolo-interactive-command"]
                .iter()
                .zip(&identities)
            {
                assert_eq!(&first_context["command_payloads"][name], identity);
            }
            script("setfacl", "#!/bin/sh\nexit 0\n");
            let retry = start(&agent, "sandbox-start", None, None, false)
                .await
                .unwrap_err()
                .to_string();
            assert!(retry.contains("user namespace holder"), "{retry}");
            assert!(root.join("namespace-attempted").exists());
            let uncertain = crate::host_runs::read(&agent.name).unwrap().unwrap();
            assert_eq!(uncertain["agent_id"], agent.id);
            assert_ne!(uncertain["run_id"], first_context["generation"]);
            assert_eq!(uncertain["state"], "starting");
            assert!(uncertain["backend_token"].is_null());
            assert!(uncertain["holder_token"].is_null());
            assert_eq!(runtime(&agent).await.unwrap()["runtime_state"], "unknown");
            assert!(
                crate::host_platform::stop_sandbox(&agent.name)
                    .await
                    .is_err()
            );
            let refused = start(&agent, "sandbox-start", None, None, false)
                .await
                .unwrap();
            assert_eq!(refused["status_code"], 409);
            assert!(refused["error"].as_str().unwrap().contains("unknown"));
            assert_eq!(
                crate::host_runs::read(&agent.name).unwrap(),
                Some(uncertain)
            );
            assert_ne!(
                read_json(&directory.join("last-start-failure.json"))
                    .unwrap()
                    .unwrap()["event_id"],
                first["event_id"]
            );
            assert_eq!(std::fs::read(root.join("policy.toml")).unwrap(), policy);
            assert_eq!(
                std::fs::read_to_string(directory.join("home/keep")).unwrap(),
                "saved home"
            );
        })
        .await;
    }

    #[tokio::test]
    async fn command_confirmation_preserves_changed_launches_and_completion() {
        let temp = tempfile::tempdir().unwrap();
        crate::host_platform::in_instance(temp.path().to_owned(), async {
            let agent = crate::host_agents::configure(
                "marker",
                &[("folder".into(), temp.path().to_string_lossy().into_owned())],
                true,
                None,
            )
            .await
            .unwrap();
            let run_id = json!("0123456789abcdef0123456789abcdef");
            write_json(
                &agent_dir(&agent.name).join("config-share/host-launch-context.json"),
                &json!({"generation":run_id}),
            )
            .unwrap();
            let pid = std::process::id();
            let token = process_token(i64::from(pid)).unwrap();
            let record = json!({"agent_id":agent.id,"name":agent.name,
                "launch_id":"launch-current","command":"exec marker","state":"launching",
                "launcher":{"kind":"foreground"},"runner_pid":pid,"runner_token":token,
                "pid":pid,"process_token":token});
            write_json(&launch_path(&agent.name), &record).unwrap();
            assert!(confirm_observed_command(&agent, &record, &run_id).unwrap());
            let confirmed = std::fs::read(launch_path(&agent.name)).unwrap();
            assert!(confirm_observed_command(&agent, &record, &run_id).unwrap());
            assert_eq!(std::fs::read(launch_path(&agent.name)).unwrap(), confirmed);
            for (key, value) in [
                ("state", json!("finishing")),
                ("state", json!("exited")),
                ("state", json!("stopping")),
                ("launch_id", json!("launch-replacement")),
                ("runner_token", json!("different-birth")),
                ("process_token", json!("different-birth")),
                ("command", json!("exec replacement")),
            ] {
                let mut changed = record.clone();
                changed[key] = value;
                write_json(&launch_path(&agent.name), &changed).unwrap();
                let saved = std::fs::read(launch_path(&agent.name)).unwrap();
                assert!(!confirm_observed_command(&agent, &record, &run_id).unwrap());
                assert_eq!(std::fs::read(launch_path(&agent.name)).unwrap(), saved);
            }
            write_json(&launch_path(&agent.name), &record).unwrap();
            assert!(!confirm_observed_command(&agent, &record, &json!("another-run")).unwrap());
            assert_eq!(
                read_json(&launch_path(&agent.name)).unwrap().unwrap(),
                record
            );
        })
        .await;
    }

    #[tokio::test]
    async fn successful_script_without_an_owned_live_terminal_remains_unknown() {
        let temp = tempfile::tempdir().unwrap();
        crate::host_platform::in_instance(temp.path().to_owned(), async {
            let workspace = temp.path().join("workspace");
            std::fs::create_dir(&workspace).unwrap();
            let script = temp.path().join("launcher.sh");
            let agent = crate::host_agents::configure(
                "marker",
                &[("folder".into(), workspace.to_string_lossy().into_owned())],
                true,
                None,
            )
            .await
            .unwrap();
            for output in ["", r#"{"pane_id":"%0","tmux_socket":"/missing-817-tmux"}"#] {
                std::fs::write(&script, format!("#!/bin/sh\nprintf '%s' '{output}'\n")).unwrap();
                std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
                let record = json!({"agent_id":agent.id,"name":agent.name,
                    "launch_id":"launch-noop","state":"starting",
                    "launcher":{"kind":"script","script":script}});
                write_json(&launch_path(&agent.name), &record).unwrap();
                launch_script(&agent, &record, PolicySource::Saved)
                    .await
                    .unwrap();
                let saved = read_json(&launch_path(&agent.name)).unwrap().unwrap();
                assert_eq!(saved["state"], "unknown");
                assert!(!reuses_current_launch(
                    &json!({"agent_state":saved["state"]})
                ));
                assert!(!saved["runner_pid"].is_number());
            }
        })
        .await;
    }

    #[tokio::test]
    async fn supervisor_observation_binds_the_launch_without_comparing_host_time() {
        let temp = tempfile::tempdir().unwrap();
        crate::host_platform::in_instance(temp.path().to_owned(), async {
            let agent = crate::host_agents::configure(
                "marker",
                &[("folder".into(), temp.path().to_string_lossy().into_owned())],
                true,
                None,
            )
            .await
            .unwrap();
            let record = json!({"agent_id":agent.id,"name":agent.name,"launch_id":"launch-current",
                "command":"exec marker","launcher":{"kind":"supervisor"},"state":"managed"});
            let run_id = json!("0123456789abcdef0123456789abcdef");
            let mut checked = json!({"schema_version":1,"name":agent.name,"generation":run_id,
                "supervision_id":record["launch_id"],"command":record["command"],
                "runtime_owner":"guest-pid1","state":"running","heartbeat_at":100.0});
            // These timestamps represent fresh checks in guests whose clocks
            // are far behind or ahead of this host. Guest check owns age.
            for heartbeat in [100.0, 10_000_000_000.0] {
                checked["heartbeat_at"] = json!(heartbeat);
                assert!(
                    validate_supervisor_observation(
                        &agent.name,
                        &agent.id,
                        &record,
                        &run_id,
                        &checked
                    )
                    .is_ok()
                );
                assert!(reuses_current_launch(
                    &json!({"agent_state":checked["state"]})
                ));
            }
            for (key, value) in [
                ("schema_version", json!(2)),
                ("name", json!("foreign")),
                ("generation", json!("foreign-run")),
                ("supervision_id", json!("old-launch")),
                ("command", json!("exec another-command")),
                ("runtime_owner", json!("host")),
                ("state", json!("unknown")),
            ] {
                let mut wrong = checked.clone();
                wrong[key] = value;
                assert!(
                    validate_supervisor_observation(
                        &agent.name,
                        &agent.id,
                        &record,
                        &run_id,
                        &wrong
                    )
                    .is_err(),
                    "{wrong}"
                );
            }
            for key in [
                "schema_version",
                "name",
                "generation",
                "supervision_id",
                "command",
                "runtime_owner",
                "state",
            ] {
                for value in [Value::Null, json!(false), json!([]), json!({})] {
                    let mut wrong = checked.clone();
                    wrong[key] = value;
                    assert!(
                        validate_supervisor_observation(
                            &agent.name,
                            &agent.id,
                            &record,
                            &run_id,
                            &wrong
                        )
                        .is_err(),
                        "{wrong}"
                    );
                }
            }
            for key in ["agent_id", "name", "launch_id", "command"] {
                let mut wrong = record.clone();
                wrong[key] = Value::Null;
                assert!(
                    validate_supervisor_observation(
                        &agent.name,
                        &agent.id,
                        &wrong,
                        &run_id,
                        &checked
                    )
                    .is_err()
                );
            }
            // The actual common transport must refuse an unavailable sandbox;
            // a raw shared-home state file cannot supply the checked result.
            write_json(&supervisor_path(&agent.name), &checked).unwrap();
            assert!(
                checked_supervisor_state(&agent, &record, &run_id)
                    .await
                    .is_err()
            );
            let observed = runtime(&agent).await.unwrap();
            assert_ne!(observed["agent_state"], "running");
            assert_eq!(
                read_json(&supervisor_path(&agent.name)).unwrap(),
                Some(checked)
            );
            assert!(!reuses_current_launch(&json!({"agent_state":"unknown"})));
            for label in ["starting", "restarting", "stopped", "failed", "exited"] {
                let mut terminal = read_json(&supervisor_path(&agent.name)).unwrap().unwrap();
                terminal["state"] = json!(label);
                assert!(
                    validate_supervisor_observation(
                        &agent.name,
                        &agent.id,
                        &record,
                        &run_id,
                        &terminal
                    )
                    .is_ok()
                );
            }
        })
        .await;
    }

    #[tokio::test]
    async fn locked_start_keeps_the_selected_name_and_identity() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("instance");
        std::fs::create_dir(&root).unwrap();
        crate::host_platform::in_instance(root.clone(), async {
            let selected = crate::host_agents::configure(
                "beta",
                &[("folder".into(), temp.path().to_string_lossy().into_owned())],
                true,
                None,
            )
            .await
            .unwrap();
            let lock = SetupLock::acquire_in(&root.join("agents/beta"), None).unwrap();
            let start = start(&selected, "start-foreground", None, None, false);
            tokio::pin!(start);
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(100), &mut start)
                    .await
                    .is_err()
            );
            let policy = root.join("policy.toml");
            let mut document: toml_edit::DocumentMut =
                std::fs::read_to_string(&policy).unwrap().parse().unwrap();
            let old = document["agents"]
                .as_table_like_mut()
                .unwrap()
                .remove("beta")
                .unwrap();
            document["agents"]["alpha"] = old;
            let changed = document.to_string();
            std::fs::write(&policy, &changed).unwrap();
            drop(lock);
            let error = start.await.unwrap_err().to_string();
            assert!(
                error.contains("beta") && error.contains("identity changed"),
                "{error}"
            );
            assert_eq!(std::fs::read_to_string(policy).unwrap(), changed);
            assert!(!root.join("agents/alpha").exists());
            assert!(!root.join("agents/beta/config-share").exists());
        })
        .await;
    }

    #[tokio::test]
    async fn explicit_start_modes_do_not_require_an_unused_launcher() {
        let temp = tempfile::tempdir().unwrap();
        crate::host_platform::in_instance(temp.path().to_owned(), async {
            let mut agent = crate::host_agents::configure(
                "marker",
                &[
                    ("folder".into(), temp.path().to_string_lossy().into_owned()),
                    ("launcher".into(), "supervisor".into()),
                ],
                true,
                None,
            )
            .await
            .unwrap();
            agent.launcher = Some("manager:/missing-817-manager".into());
            assert!(validate_start_launcher(&agent, "start", PolicySource::Saved).is_err());
            assert_eq!(
                validate_start_launcher(&agent, "start-foreground", PolicySource::Saved).unwrap()["kind"],
                "foreground"
            );
            assert_eq!(
                validate_start_launcher(&agent, "sandbox-start", PolicySource::Saved).unwrap()["kind"],
                "sandbox-only"
            );
        })
        .await;
    }

    #[test]
    fn guest_home_changes_cannot_replace_the_active_host_setup_lock() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("agent");
        let first = SetupLock::acquire_in(&directory, None).unwrap();
        let guest = directory.join("home/.safeyolo");
        std::fs::create_dir_all(&guest).unwrap();
        let replaced = guest.join("host-setup.lock");
        std::fs::write(&replaced, b"guest replacement").unwrap();
        std::fs::remove_file(&replaced).unwrap();
        let second = SetupLock::acquire_in(
            &directory,
            Some(std::time::Instant::now() + std::time::Duration::from_millis(10)),
        );
        assert!(second.is_err(), "guest home bypassed the active host lock");
        drop(first);
        assert!(SetupLock::acquire_in(&directory, None).is_ok());
    }

    #[test]
    fn inherited_setup_lock_preserves_the_parent_barrier_and_agent_binding() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("agent");
        let parent = SetupLock::acquire_in(&directory, None).unwrap();
        let same_inode_without_the_lock = SetupLock::open_in(&directory).unwrap();
        assert!(
            SetupLock::inherit_in(&directory, same_inode_without_the_lock.as_raw_fd()).is_err()
        );
        let inherited = SetupLock::inherit_in(&directory, parent._file.as_raw_fd()).unwrap();
        drop(inherited);
        assert!(SetupLock::acquire_in(&directory, Some(std::time::Instant::now())).is_err());
        assert!(
            SetupLock::inherit_in(&root.path().join("other"), parent._file.as_raw_fd()).is_err()
        );
        assert_ne!(
            unsafe { libc::fcntl(parent._file.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        drop(parent);
        assert!(SetupLock::acquire_in(&directory, None).is_ok());
    }
}
