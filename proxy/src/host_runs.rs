//! The current sandbox incarnation and its independently observed controls.

use crate::{Error, host_platform::config_dir};
use serde_json::{Value, json};
use std::{path::PathBuf, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

pub(crate) fn path(name: &str) -> PathBuf {
    config_dir().join("agents").join(name).join("runtime.json")
}
pub(crate) fn read(name: &str) -> Result<Option<Value>, Error> {
    crate::guest_commands::read_state(&path(name))
}

pub use safeyolo_host_executor::AgentRun;

pub(crate) fn authority(root: &std::path::Path, name: &str, agent_id: &str) -> Option<AgentRun> {
    let run =
        crate::guest_commands::read_state(&root.join("agents").join(name).join("runtime.json"))
            .ok()??;
    let context = crate::guest_commands::read_state(
        &root
            .join("agents")
            .join(name)
            .join("config-share/host-launch-context.json"),
    )
    .ok()??;
    let generation = run["run_id"].as_str()?;
    if run["name"] != name
        || run["agent_id"] != agent_id
        || !matches!(run["state"].as_str(), Some("starting" | "running"))
        || context["agent_id"] != agent_id
        || context["generation"] != generation
        || generation.len() != 32
        || !generation.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let pid = run["backend_pid"].as_i64().filter(|pid| *pid > 0)?;
    #[cfg(target_os = "linux")]
    {
        if crate::host_lifecycle::process_token(pid).as_deref() != run["backend_token"].as_str() {
            return None;
        }
        let command = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        let runsc_root = std::env::var_os("SAFEYOLO_RUNSC_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| root.join("run"));
        if !crate::host_platform::is_runsc_boot(
            &command,
            &format!("safeyolo-{generation}"),
            &runsc_root,
        ) {
            return None;
        }
    }
    #[cfg(target_os = "macos")]
    if crate::host_platform::vm_process_token_in(root, name, i32::try_from(pid).ok()?).as_deref()
        != run["backend_token"].as_str()
    {
        return None;
    }
    #[cfg(windows)]
    {
        // Saved JSON is not a host-observed Hyper-V VM/run binding. Until the
        // native backend supplies that observation it grants no guest authority.
        let _ = pid;
        return None;
    }
    Some(AgentRun {
        agent: name.into(),
        agent_id: agent_id.into(),
        run_id: generation.into(),
    })
}

impl safeyolo_host_executor::AgentRunPolicy for crate::policy::Policy {
    fn run_is_current(&self, run: &AgentRun) -> bool {
        self.evidence_agent_id(&run.agent) == Some(run.agent_id.as_str())
            && self.agent_run(&run.agent).as_ref() == Some(run)
    }
}

pub(crate) fn save(name: &str, value: &Value) -> Result<(), Error> {
    crate::guest_commands::write_json(&path(name), value)
}
pub(crate) fn id(name: &str) -> Result<String, Error> {
    current_id(name)?.ok_or_else(|| {
        "current sandbox identity is missing; run agent status to inspect control health".into()
    })
}

fn current_id(name: &str) -> Result<Option<String>, Error> {
    let Some(record) = crate::guest_commands::read_state(
        &config_dir()
            .join("agents")
            .join(name)
            .join("config-share/host-launch-context.json"),
    )?
    else {
        return Ok(None);
    };
    let id = record["generation"]
        .as_str()
        .ok_or("current sandbox generation is missing")?;
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid sandbox generation".into());
    }
    Ok(Some(format!("safeyolo-{id}")))
}

// A denied lookup or a dangling link is evidence of uncertainty, not absence.
// Presence alone never authorizes namespace entry or signalling.
fn backend_path_present(path: &std::path::Path) -> Result<bool, Error> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[cfg(target_os = "linux")]
fn runsc_metadata_present(root: &std::path::Path, id: &str) -> Result<bool, Error> {
    // runsc combines the root container and sandbox IDs in its state filename.
    for extension in ["state", "lock"] {
        if backend_path_present(&root.join(format!("{id}_sandbox:{id}.{extension}")))? {
            return Ok(true);
        }
    }
    Ok(false)
}

// Only the owner of a proved pre-backend failure may use this guard. Missing
// process receipts alone never establish that a failed backend is absent.
#[cfg(target_os = "linux")]
pub(crate) fn require_absent_preboot_controls(name: &str) -> Result<(), Error> {
    let directory = config_dir().join("agents").join(name);
    for handle in ["userns.pid", "container.pid"] {
        if backend_path_present(&directory.join(handle))? {
            return Err("preboot sandbox control exists; saved state was preserved".into());
        }
    }
    if runsc_metadata_present(&crate::host_platform::runsc_root(), &id(name)?)? {
        return Err("preboot runsc state exists; saved state was preserved".into());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn remove_runsc_state(root: &std::path::Path, id: &str) -> Result<(), Error> {
    for extension in ["state", "lock"] {
        match std::fs::remove_file(root.join(format!("{id}_sandbox:{id}.{extension}"))) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

pub(crate) fn remember_process(name: &str, key: &str, pid: u32) -> Result<(), Error> {
    let mut run = read(name)?.ok_or("current sandbox record is missing")?;
    let token = crate::host_lifecycle::process_token(i64::from(pid))
        .ok_or("sandbox process identity is unavailable")?;
    run[format!("{key}_pid")] = pid.into();
    run[format!("{key}_token")] = token.into();
    save(name, &run)
}

#[cfg(target_os = "macos")]
fn process_matches(name: &str, run: &Value, key: &str) -> bool {
    run[format!("{key}_pid")]
        .as_i64()
        .zip(run[format!("{key}_token")].as_str())
        .is_some_and(|(pid, token)| {
            i32::try_from(pid)
                .ok()
                .and_then(|pid| crate::host_platform::vm_process_token(name, pid))
                .as_deref()
                == Some(token)
        })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn saved_backend_is_dead(run: &Value) -> bool {
    saved_process_is_dead(run, "backend")
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn process_is_absent(pid: i32) -> bool {
    pid > 0
        && (unsafe { libc::kill(pid, 0) }) != 0
        && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

#[cfg(windows)]
pub(crate) fn process_is_absent(pid: i32) -> bool {
    let Some(pid) = u32::try_from(pid).ok().filter(|pid| *pid > 0) else {
        return false;
    };
    match safeyolo_host_executor::windows::HostProcess::open(pid) {
        Ok(process) => process.has_exited().unwrap_or(false),
        // Windows reports ERROR_INVALID_PARAMETER for a PID which does not
        // exist. Access denied and inspection failures are still unknown.
        Err(error) => error.raw_os_error() == Some(87),
    }
}

pub(crate) fn saved_process_is_dead(run: &Value, key: &str) -> bool {
    let Some(pid) = run[format!("{key}_pid")]
        .as_i64()
        .and_then(|pid| i32::try_from(pid).ok())
        .filter(|pid| *pid > 0)
    else {
        return false;
    };
    let Some(token) = run[format!("{key}_token")].as_str() else {
        return false;
    };
    let mut fields = token.split(':');
    let (Some(platform), Some(first), Some(second), Some(third), None) = (
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
    ) else {
        return false;
    };
    #[cfg(target_os = "linux")]
    if platform != "linux"
        || !uuid::Uuid::parse_str(first).is_ok_and(|boot| boot.hyphenated().to_string() == first)
        || second != pid.to_string()
        || !third
            .parse::<u64>()
            .is_ok_and(|ticks| ticks.to_string() == third)
    {
        return false;
    }
    #[cfg(target_os = "macos")]
    if platform != "darwin"
        || first != pid.to_string()
        || !second
            .parse::<u64>()
            .is_ok_and(|seconds| seconds > 0 && seconds.to_string() == second)
        || !third
            .parse::<u64>()
            .is_ok_and(|micros| micros < 1_000_000 && micros.to_string() == third)
    {
        return false;
    }
    #[cfg(windows)]
    if platform != "windows"
        || first != pid.to_string()
        || !second
            .parse::<u32>()
            .is_ok_and(|value| value.to_string() == second)
        || !third
            .parse::<u32>()
            .is_ok_and(|value| value.to_string() == third)
    {
        return false;
    }
    // Failed identity lookup can mean denied inspection. Require observed
    // death; a live unrelated PID or an inspection error stays unknown.
    if process_is_absent(pid) {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        // An unreaped sentry cannot run guest work. Its birth must still match;
        // a different zombie at a reused PID is conflicting evidence.
        std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
            stat.rsplit_once(')').is_some_and(|(_, suffix)| {
                let fields = suffix.split_whitespace().collect::<Vec<_>>();
                matches!(fields.first(), Some(&"Z" | &"X"))
                    && fields.get(19) == Some(&third)
                    && std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
                        .is_ok_and(|boot| boot.trim() == first)
            })
        })
    }
    #[cfg(any(target_os = "macos", windows))]
    {
        false
    }
}

#[cfg(target_os = "linux")]
fn stopped_before_backend(
    name: &str,
    run: &Value,
    root: &std::path::Path,
    id: &str,
) -> Result<bool, Error> {
    if run["state"] != "stopped"
        || !run["backend_pid"].is_null()
        || !run["backend_token"].is_null()
        || !saved_process_is_dead(run, "holder")
        || runsc_metadata_present(root, id)?
    {
        return Ok(false);
    }
    for handle in ["userns.pid", "container.pid"] {
        if backend_path_present(&config_dir().join("agents").join(name).join(handle))? {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) async fn control(name: &str, mut request: Value) -> Result<Value, Error> {
    if !crate::host_platform::valid_agent_name(name) {
        return Err("invalid agent name".into());
    }
    let operation = request["operation"]
        .as_str()
        .ok_or("control operation is required")?
        .to_owned();
    request["operation"] = operation.clone().into();
    let bytes = serde_json::to_vec(&request)?;
    if bytes.len() >= 65536 {
        return Err("VM control request exceeds 64 KiB".into());
    }
    tokio::time::timeout(Duration::from_secs(3), async {
        let socket = safeyolo_local_transport::Stream::connect(
            config_dir()
                .join("data/vm-control")
                .join(format!("{name}.sock")),
        )
        .await?;
        #[cfg(target_os = "macos")]
        let peer_pid = {
            use std::os::fd::AsRawFd;
            let mut pid: libc::pid_t = 0;
            let mut length = std::mem::size_of_val(&pid) as libc::socklen_t;
            // Darwin LOCAL_PEERPID identifies the server independently of
            // the response body and the persisted VM handle.
            if unsafe {
                libc::getsockopt(
                    socket.as_raw_fd(),
                    0,
                    2,
                    (&mut pid as *mut libc::pid_t).cast(),
                    &mut length,
                )
            } != 0
                || crate::host_platform::vm_process_token(name, pid).is_none()
            {
                return Err("private control peer is not this agent's installed VZ helper".into());
            }
            pid
        };
        #[cfg(unix)]
        let (reader, mut writer) = socket.into_split();
        #[cfg(windows)]
        let (reader, mut writer) = tokio::io::split(socket);
        writer.write_all(&bytes).await?;
        writer.write_all(b"\n").await?;
        let mut reader = tokio::io::BufReader::new(reader);
        let mut response = Vec::new();
        loop {
            let buffer = reader.fill_buf().await?;
            if buffer.is_empty() {
                return Err("helper closed the control socket before a response".into());
            }
            let count = buffer
                .iter()
                .position(|b| *b == b'\n')
                .map_or(buffer.len(), |i| i + 1);
            let complete = buffer[count - 1] == b'\n';
            response.extend_from_slice(&buffer[..count]);
            reader.consume(count);
            if response.len() > 2 * 1024 * 1024 {
                return Err("VM control response exceeds 2 MiB".into());
            }
            if complete {
                break;
            }
        }
        let response: Value = serde_json::from_slice(&response)?;
        #[cfg(target_os = "macos")]
        if operation == "status" && response["pid"].as_i64() != Some(i64::from(peer_pid)) {
            return Err("private control response has a conflicting helper PID".into());
        }
        if response["schema_version"] != 1
            || response["ok"] != true
            || response["instance"].as_str().is_none_or(str::is_empty)
        {
            return Err(format!(
                "VM control {operation} refused or unverified: {}",
                response["error"]
            )
            .into());
        }
        Ok::<Value, Error>(response)
    })
    .await
    .map_err(|_| "VM control deadline expired; inspect agent diagnostics".to_owned())?
}

/// Backend evidence is separate from the saved host handle. Incomplete or
/// conflicting evidence must hold start rather than permit a replacement.
pub async fn observe(name: &str) -> Value {
    match observe_checked(name).await {
        Ok(value) => value,
        Err(error) => json!({"runtime_state":"unknown","control_state":"unknown","run_id":null,
            "exec":false,"port_forward":false,"error":error.to_string(),"next_action":"run agent diagnostics; preserve the existing backend before recovery or stop"}),
    }
}

async fn observe_checked(name: &str) -> Result<Value, Error> {
    let saved = read(name);
    let run = saved.as_ref().ok().and_then(|value| value.as_ref());
    #[cfg(target_os = "linux")]
    {
        let holder = crate::host_platform::userns_pid(name).is_some();
        let control = crate::host_platform::control_pid(name).is_some();
        let id = current_id(name)?;
        let root = crate::host_platform::runsc_root();
        let mut state_error = None;
        if control && let Some(id) = &id {
            let output = tokio::time::timeout(Duration::from_secs(3), async {
                Ok::<_, Error>(
                    crate::host_platform::runsc_command(name)?
                        .args(["state", id])
                        .kill_on_drop(true)
                        .output()
                        .await?,
                )
            })
            .await;
            let output = match output {
                Ok(Ok(output)) => Some(output),
                Ok(Err(error)) => {
                    state_error = Some(format!("runsc state failed: {error}"));
                    None
                }
                Err(_) => {
                    state_error = Some("runsc state deadline expired".to_owned());
                    None
                }
            };
            if let Some(output) = output {
                if output.status.success() {
                    let state: Value = serde_json::from_slice(&output.stdout)?;
                    if state["id"] != id.as_str() {
                        return Err("runsc returned a different sandbox identity".into());
                    }
                    if state["status"] == "running" || state["status"] == "created" {
                        let run_id = id.trim_start_matches("safeyolo-");
                        let recorded = run.is_some_and(|run| run["run_id"] == run_id);
                        let ready = state["status"] == "running"
                            && run.is_none_or(|run| {
                                run["linux"]["extra_share_startup"] != "starting"
                            });
                        return Ok(
                            json!({"runtime_state":if !recorded || !holder {"degraded"} else if ready {"running"} else {"starting"},"control_state":if holder {"ready"} else {"recovered"},
                        "run_id":run_id,"exec":ready,"port_forward":ready,"backend":state,
                        "next_action":if !recorded {json!(format!("run agent diagnostics {name} to inspect the live backend; agent stop {name} remains available"))} else if !holder {json!(format!("run agent diagnostics {name} to inspect recovered namespace control; agent stop {name} remains available"))} else {Value::Null},
                        "error":if !recorded {json!("current-run record is missing or corrupt; backend remains live")} else if !holder {json!("namespace holder is missing; control uses the verified surviving backend namespaces")} else {Value::Null}}),
                        );
                    }
                    if state["status"] == "stopped" {
                        return Ok(json!({"runtime_state":"stopped","control_state":"ready",
                        "run_id":id.trim_start_matches("safeyolo-"),"exec":false,"port_forward":false,
                        "backend":state}));
                    }
                    state_error = Some(format!(
                        "runsc returned an unrecognized sandbox state: {}",
                        state["status"]
                    ));
                } else {
                    state_error = Some(format!("runsc state failed ({})", output.status));
                }
            }
            // A failed state command does not erase the independently checked
            // sentry below. Its lifetime and control availability are separate.
        }
        if let Some(run) = run
            && crate::host_platform::backend_pid(name).is_some()
        {
            return Ok(
                json!({"runtime_state":"degraded","control_state":"unavailable","run_id":run["run_id"],
                "exec":false,"port_forward":false,"error":format!("{}; verified backend remains live", state_error.as_deref().unwrap_or("runsc control is unavailable")),
                "next_action":"agent stop uses the verified backend process; exec and port forwarding require verified runsc state and namespaces"}),
            );
        }
        if control
            || id
                .as_ref()
                .map(|id| runsc_metadata_present(&root, id))
                .transpose()?
                .unwrap_or(false)
        {
            if !control
                && let (Some(id), Some(run)) = (&id, run)
                && run["run_id"].as_str() == Some(id.trim_start_matches("safeyolo-"))
                && saved_backend_is_dead(run)
            {
                // Observation is read-only. The backend object makes the
                // existing locked stop/start callers retire stale metadata.
                return Ok(json!({"runtime_state":"stopped","control_state":"stopped",
                    "run_id":run["run_id"],"exec":false,"port_forward":false,
                    "backend":{"id":id,"status":"stopped","pid":0}}));
            }
            return Err(state_error.unwrap_or_else(|| "sandbox backend or namespace exists without verified runtime evidence; start is held".to_owned()).into());
        }
        if let (Some(id), Some(run)) = (&id, run)
            && run["run_id"].as_str() != Some(id.trim_start_matches("safeyolo-"))
        {
            return Err(
                "current-run record conflicts with the sandbox generation; state was preserved"
                    .into(),
            );
        }
        if let Some(run) = run
            && run["backend_pid"].as_i64().is_some_and(|pid| {
                crate::host_lifecycle::process_token(pid).as_deref()
                    == run["backend_token"].as_str()
            })
        {
            return Err("saved backend PID identifies an unrelated process; no runtime or signal authority was inferred".into());
        }
    }
    #[cfg(target_os = "macos")]
    {
        if config_dir()
            .join("data/vm-control")
            .join(format!("{name}.sock"))
            .exists()
        {
            match control(name, json!({"operation":"status"})).await {
                Ok(status) => {
                    if status["agent"] != name {
                        return Err("VZ control identifies another agent".into());
                    }
                    let pid = status["pid"]
                        .as_i64()
                        .ok_or("VZ control has no helper PID")?;
                    if crate::host_platform::vm_process_token(name, pid as i32).is_none() {
                        return Err("VZ control PID does not identify the installed helper".into());
                    }
                    let run_id = id(name)?.trim_start_matches("safeyolo-").to_owned();
                    let matched = run.is_some_and(|run| {
                        run["run_id"] == run_id && run["helper_instance"] == status["instance"]
                    });
                    let ready = status["vm"]["state"] == "running";
                    return Ok(
                        json!({"runtime_state":if !matched {"degraded"} else if ready {"running"} else {"unknown"},"control_state":"ready","run_id":run_id,
                        "exec":ready,"port_forward":ready,"backend":status,
                        "next_action":if !matched || !ready {json!(format!("run agent diagnostics {name} to inspect the identified VZ helper; agent stop {name} remains available"))} else {Value::Null},
                        "error":if !matched {json!("saved host handle is incomplete; private control still identifies the live helper")} else if !ready {json!("helper is responsive but its VM is not running")} else {Value::Null}}),
                    );
                }
                Err(error) if run.is_some_and(|run| process_matches(name, run, "backend")) => {
                    return Ok(
                        json!({"runtime_state":"degraded","control_state":"unavailable","run_id":run.unwrap()["run_id"],"exec":false,"port_forward":false,"error":error.to_string(),
                        "next_action":format!("run agent diagnostics {name} to inspect the unavailable private control path; agent stop {name} uses the verified helper identity")}),
                    );
                }
                Err(error)
                    if error.downcast_ref::<std::io::Error>().is_some_and(|error| {
                        error.kind() == std::io::ErrorKind::ConnectionRefused
                    }) && run.is_some_and(saved_backend_is_dead) => {}
                Err(error) => return Err(error),
            }
        }
        if run.is_some_and(|run| process_matches(name, run, "backend")) {
            return Err(
                "VZ helper remains live but its private control path is unavailable".into(),
            );
        }
        if run.is_some_and(|run| !saved_backend_is_dead(run)) {
            return Err(
                "VZ backend absence is unverified; the saved handle is incomplete or identifies a live unrelated process"
                    .into(),
            );
        }
    }
    if saved.is_err() {
        return Err("current-run record is corrupt; backend absence is unverified".into());
    }
    if let Some(run) = run {
        let generation = run["run_id"]
            .as_str()
            .ok_or("current-run record has no sandbox generation; backend absence is unverified")?;
        if generation.len() != 32 || !generation.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("current-run record has an invalid sandbox generation; backend absence is unverified".into());
        }
        #[cfg(target_os = "linux")]
        if !saved_backend_is_dead(run)
            && !stopped_before_backend(name, run, &crate::host_platform::runsc_root(), &id(name)?)?
        {
            return Err("runsc backend absence is unverified; the saved handle is incomplete or identifies a live unrelated process".into());
        }
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if run.is_none() {
        #[cfg(target_os = "linux")]
        let handles = ["userns.pid", "container.pid"];
        #[cfg(target_os = "macos")]
        let handles = ["vm.pid", "vm.token"];
        let directory = config_dir().join("agents").join(name);
        for handle in handles {
            if backend_path_present(&directory.join(handle))? {
                return Err("current-run record is missing; saved backend handles cannot prove the sandbox stopped; no process was accepted or signalled".into());
            }
        }
    }
    // A dead identified backend is stopped. Diagnostic observation is read-only;
    // explicit stop/recovery cleans stale handles under the lifecycle lock.
    Ok(
        json!({"runtime_state":"stopped","control_state":"stopped","run_id":run.map(|run|run["run_id"].clone()),"exec":false,"port_forward":false}),
    )
}

#[cfg(target_os = "linux")]
pub(crate) fn verified_stop_backend(
    name: &str,
) -> Result<(String, Option<std::os::fd::OwnedFd>), Error> {
    use std::os::fd::{FromRawFd, OwnedFd};

    let run = read(name)?
        .ok_or("backend process identity is stale or unverified; no process was signalled")?;
    let id = id(name)?;
    let root = crate::host_platform::runsc_root();
    if run["run_id"].as_str() == Some(id.trim_start_matches("safeyolo-"))
        && (saved_backend_is_dead(&run) || stopped_before_backend(name, &run, &root, &id)?)
    {
        return Ok((id, None));
    }
    let pid = crate::host_platform::backend_pid(name)
        .ok_or("backend process identity is stale or unverified; no process was signalled")?;
    // Bind the signal and exit observation to this process, not a PID that
    // can be reused between validation and termination.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(format!(
            "could not open the verified runsc backend: {}; no process was signalled; run agent diagnostics {name}",
            std::io::Error::last_os_error()
        ).into());
    }
    let backend = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    if crate::host_platform::backend_pid(name) != Some(pid)
        || crate::host_platform::checked_namespace(pid) != Some(pid)
    {
        return Err("backend birth, run or namespaces are unverified; no process was signalled; backend state was preserved".into());
    }
    Ok((id, Some(backend)))
}

#[cfg(target_os = "linux")]
pub(crate) async fn stop_without_holder(name: &str) -> Result<(), Error> {
    use std::os::fd::AsRawFd;

    let (id, backend) = verified_stop_backend(name)?;
    let root = crate::host_platform::runsc_root();
    let Some(backend) = backend else {
        // The owner may have exited before stop acquired its lock. Only
        // matching dead metadata is retired; no process needs signalling.
        return remove_runsc_state(&root, &id);
    };
    if unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            backend.as_raw_fd(),
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    } != 0
    {
        return Err(format!(
            "could not stop the verified runsc backend: {}; backend state was preserved; run agent diagnostics {name}",
            std::io::Error::last_os_error()
        ).into());
    }
    wait_for_pidfd_exit(&backend, Duration::from_secs(5))
        .await
        .map_err(|error| {
            format!("could not observe the owned runsc workload exit: {error}; backend state was preserved; run agent diagnostics {name}")
        })?;
    // The verified sentry has exited. Without its namespaces runsc cannot
    // delete its stale metadata; retire only this incarnation's state/lock
    // files before reporting the owned stop complete.
    remove_runsc_state(&root, &id)
}

#[cfg(target_os = "linux")]
pub(crate) async fn wait_for_pidfd_exit(
    process: &std::os::fd::OwnedFd,
    timeout: Duration,
) -> std::io::Result<()> {
    use std::{io, os::fd::AsRawFd};

    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let mut exit = libc::pollfd {
            fd: process.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut exit, 1, 0) };
        if ready > 0 && exit.revents & libc::POLLIN != 0 {
            return Ok(());
        }
        if ready < 0 {
            return Err(io::Error::last_os_error());
        }
        if ready > 0 {
            return Err(io::Error::other(format!(
                "unexpected process-handle poll events: {}",
                exit.revents
            )));
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "process did not exit before the stop deadline",
            ));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::fd::{FromRawFd, OwnedFd};

    #[tokio::test]
    async fn cleaned_failed_start_requires_dead_holder_and_absent_backend_state() {
        let temp = tempfile::tempdir().unwrap();
        crate::host_platform::in_instance(temp.path().to_owned(), async {
            let name = "failed";
            let directory = config_dir().join("agents").join(name);
            std::fs::create_dir_all(directory.join("config-share")).unwrap();
            let generation = "0123456789abcdef0123456789abcdef";
            std::fs::write(directory.join("config-share/host-launch-context.json"), json!({"generation":generation}).to_string()).unwrap();
            let mut holder = tokio::process::Command::new("/bin/sleep").arg("30").kill_on_drop(true).spawn().unwrap();
            let pid = holder.id().unwrap();
            let token = crate::host_lifecycle::process_token(i64::from(pid)).unwrap();
            let stopped = json!({"run_id":generation,"state":"stopped","holder_pid":pid,"holder_token":token});
            save(name, &stopped).unwrap();
            assert_eq!(observe(name).await["runtime_state"], "unknown");
            assert!(stop_without_holder(name).await.is_err());
            assert!(holder.try_wait().unwrap().is_none(), "an unverified live holder was signalled");
            holder.kill().await.unwrap();
            holder.wait().await.unwrap();

            for defect in ["starting", "missing-token", "bad-token", "metadata", "handle", "generation"] {
                let mut run = stopped.clone();
                let metadata = crate::host_platform::runsc_root().join(format!("safeyolo-{generation}_sandbox:safeyolo-{generation}.state"));
                match defect {
                    "starting" => run["state"] = "starting".into(),
                    "missing-token" => run["holder_token"] = Value::Null,
                    "bad-token" => run["holder_token"] = "not-a-process-birth".into(),
                    "metadata" => { std::fs::create_dir_all(metadata.parent().unwrap()).unwrap(); std::fs::write(&metadata, b"unverified").unwrap(); },
                    "handle" => { std::os::unix::fs::symlink("absent", directory.join("userns.pid")).unwrap(); },
                    "generation" => run["run_id"] = "fedcba9876543210fedcba9876543210".into(),
                    _ => unreachable!(),
                }
                save(name, &run).unwrap();
                assert_eq!(observe(name).await["runtime_state"], "unknown", "{defect}");
                assert!(stop_without_holder(name).await.is_err(), "{defect}");
                assert_eq!(read(name).unwrap().unwrap(), run, "{defect}");
                if defect == "metadata" { std::fs::remove_file(metadata).unwrap(); }
                if defect == "handle" { std::fs::remove_file(directory.join("userns.pid")).unwrap(); }
            }
            let mut foreign = tokio::process::Command::new("/bin/sleep").arg("30").kill_on_drop(true).spawn().unwrap();
            let mut run = stopped.clone();
            run["backend_pid"] = foreign.id().unwrap().into();
            run["backend_token"] = crate::host_lifecycle::process_token(i64::from(foreign.id().unwrap())).unwrap().into();
            save(name, &run).unwrap();
            assert_eq!(observe(name).await["runtime_state"], "unknown");
            assert!(stop_without_holder(name).await.is_err());
            assert!(foreign.try_wait().unwrap().is_none(), "a foreign process was signalled");
            foreign.kill().await.unwrap();
            save(name, &stopped).unwrap();
            assert_eq!(observe(name).await["runtime_state"], "stopped");
            stop_without_holder(name).await.unwrap();
            assert_eq!(read(name).unwrap().unwrap(), stopped);
        }).await;
    }

    #[tokio::test]
    async fn pidfd_exit_wait_times_out_without_signalling_then_observes_exit() {
        let mut child = tokio::process::Command::new("/bin/sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id().unwrap(), 0) };
        assert!(fd >= 0);
        let process = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        assert_eq!(
            wait_for_pidfd_exit(&process, Duration::from_millis(50))
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::TimedOut
        );
        assert!(child.try_wait().unwrap().is_none());
        let stop = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            child.kill().await.unwrap();
        });
        wait_for_pidfd_exit(&process, Duration::from_secs(5))
            .await
            .unwrap();
        stop.await.unwrap();
    }
}
