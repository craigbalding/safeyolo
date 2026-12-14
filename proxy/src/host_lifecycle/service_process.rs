//! Process identity and signalling shared by the managed proxy and NATS.
//! Callers also verify the executable and selected configuration before signalling.
use crate::Error;
use serde_json::Value;
use std::{fs, time::Duration};

pub(crate) fn identity(value: &Value) -> Result<(i32, &str), Error> {
    let pid = value["pid"]
        .as_i64()
        .and_then(|p| i32::try_from(p).ok())
        .filter(|p| *p > 0)
        .ok_or("invalid PID")?;
    let token = value["token"]
        .as_str()
        .filter(|t| !t.is_empty())
        .ok_or("invalid process token")?;
    Ok((pid, token))
}
pub(crate) fn same_process(value: &Value) -> Result<bool, Error> {
    let (pid, token) = identity(value)?;
    match crate::host_lifecycle::process_token(i64::from(pid)) {
        Some(current) => Ok(current == token),
        None if cfg!(target_os = "linux")
            && fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .is_some_and(|s| {
                    s.rsplit_once(')')
                        .is_some_and(|(_, tail)| tail.split_whitespace().next() == Some("Z"))
                }) =>
        {
            Ok(false)
        }
        None if crate::host_runs::process_is_absent(pid) => Ok(false),
        #[cfg(target_os = "macos")]
        None if macos_process_has_exited(
            pid,
            safeyolo_coord_client::process_identity::macos_process_is_zombie,
            crate::host_runs::process_is_absent,
        ) =>
        {
            Ok(false)
        }
        None => Err("recorded process identity is unavailable; ownership is unknown".into()),
    }
}

#[cfg(any(target_os = "macos", test))]
fn macos_process_has_exited(
    pid: i32,
    is_zombie: impl FnOnce(i32) -> bool,
    is_absent: impl FnOnce(i32) -> bool,
) -> bool {
    // The parent can reap its child while ps observes it. Only a final ESRCH
    // establishes absence after an unsuccessful zombie observation.
    is_zombie(pid) || is_absent(pid)
}

fn signal(pid: i32, token: &str, signal: i32) -> Result<(), Error> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if raw < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let handle = unsafe { OwnedFd::from_raw_fd(raw as i32) };
        if crate::host_lifecycle::process_token(i64::from(pid)).as_deref() != Some(token) {
            return Err("process changed before signaling; record retained".into());
        }
        if unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                handle.as_raw_fd(),
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        } < 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        if crate::host_lifecycle::process_token(i64::from(pid)).as_deref() != Some(token) {
            return Err("process changed before signaling; record retained".into());
        }
        if unsafe { libc::kill(pid, signal) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    Ok(())
}

pub(crate) async fn stop(record: &Value, force: bool, seconds: u64) -> Result<(), Error> {
    if stop_with_deadline(record, force, seconds).await? == StopOutcome::TimedOut {
        let command = crate::host_lifecycle::recovery_command()?;
        let next = if force {
            format!("Inspect {command} doctor before retrying.")
        } else {
            format!(
                "Run {command} stop --force to kill the verified proxy and managed NATS. Agent sandboxes stay running. In-flight requests and unsaved messages can be lost."
            )
        };
        return Err(format!(
            "did not stop within {seconds} seconds. Process record retained. {next}"
        )
        .into());
    }
    Ok(())
}

#[derive(PartialEq, Eq)]
pub(crate) enum StopOutcome {
    Stopped,
    TimedOut,
}

// Doctor can offer a proxy-only escalation on this deadline. Other signal
// or process identity failures must never trigger that offer.
pub(crate) async fn stop_with_deadline(
    record: &Value,
    force: bool,
    seconds: u64,
) -> Result<StopOutcome, Error> {
    let (pid, token) = identity(record)?;
    signal(
        pid,
        token,
        if force { libc::SIGKILL } else { libc::SIGTERM },
    )?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(seconds);
    while same_process(record)? {
        if tokio::time::Instant::now() >= deadline {
            return Ok(StopOutcome::TimedOut);
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Ok(StopOutcome::Stopped)
}

#[cfg(test)]
#[path = "../../component-tests/runtime/service_process.rs"]
mod tests;
