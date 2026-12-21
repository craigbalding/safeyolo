//! Content-free setup feedback shared by the shipped guest launchers.

use crate::{
    Error,
    client_observations::{Stage, Trace},
};
use std::{
    ffi::OsString,
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::{
    process::Command,
    signal::unix::{SignalKind, signal},
};

#[derive(Debug)]
pub struct Interrupted {
    pub code: i32,
    detail: String,
}
impl std::fmt::Display for Interrupted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.detail.fmt(f)
    }
}
impl std::error::Error for Interrupted {}

fn phase(name: &str) -> Result<(Stage, &'static str, &'static str), Error> {
    Ok(match name {
        "lookup" => (
            Stage::PackageLookup,
            "checking available package versions",
            "Inspect network access and package registry availability",
        ),
        "runtime" => (
            Stage::Runtime,
            "checking or installing the runtime",
            "Check the runtime installer and network access",
        ),
        "download" => (
            Stage::PackageDownload,
            "downloading the selected package",
            "Inspect network and credential approvals on the host",
        ),
        "integrity" => (
            Stage::IntegrityVerification,
            "verifying package integrity",
            "Repair or reacquire the selected package; do not bypass verification",
        ),
        "install" => (
            Stage::Installation,
            "installing the verified package",
            "Check dependencies and free space in this agent's home",
        ),
        "download-install" => (
            Stage::PackageDownload,
            "downloading, verifying and installing the selected package",
            "Inspect approvals, network access and the selected installer on the host",
        ),
        "gateway" => (
            Stage::GatewaySetup,
            "checking saved authentication and gateway configuration",
            "Inspect this agent's authentication and pending approvals on the host",
        ),
        "readiness" => (
            Stage::ReadinessCheck,
            "checking the installed executable",
            "Repair the selected installation before relaunching",
        ),
        "ready" => (
            Stage::SetupComplete,
            "setup verified; opening the client (login and provider readiness are not yet observed)",
            "",
        ),
        _ => return Err("unknown client setup stage".into()),
    })
}

pub async fn run(client: &str, name: &str, command: &[OsString]) -> Result<(), Error> {
    if !matches!(client, "codex" | "claude" | "pi") {
        return Err("client setup requires codex, claude or pi".into());
    }
    let (stage, description, recovery) = phase(name)?;
    let trace = Trace::guest(client, None);
    trace.event(stage, None);
    eprintln!("SafeYolo {client}: {description} (0s).");
    let Some(executable) = command.first() else {
        return Ok(());
    };
    // Installers can include credentials and prompts in their diagnostics.
    // Keep stdout for callers which consume a package filename or version.
    // Only fixed stage/error text is emitted on stderr.
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    let mut child = Command::new(executable)
        .args(&command[1..])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .kill_on_drop(true)
        .spawn().map_err(|_| {
            trace.event(Stage::SetupFailed, None);
            format!("{client} {name} could not start. {recovery}. Saved state is retained; repeat launch for the same agent after repair")
        })?;
    let group = child.id().ok_or("setup command has no process identity")? as i32;
    let started = Instant::now();
    let mut tick = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let status = loop {
        let interrupted = tokio::select! {
            result = child.wait() => break result?,
            _ = tick.tick() => {
                eprintln!("SafeYolo {client}: {description} ({}s). Still waiting; the cause is unknown. Inspect pending approvals on the host; no request is retried.", started.elapsed().as_secs());
                continue;
            },
            _ = interrupt.recv() => libc::SIGINT,
            _ = terminate.recv() => libc::SIGTERM,
            _ = hangup.recv() => libc::SIGHUP,
        };
        // This helper created the process group. Never signal unrelated work.
        unsafe {
            libc::kill(-group, interrupted);
        }
        // Keep the child unreaped until the final group signal, so its PID
        // cannot be reused for another process group during cleanup.
        tokio::time::sleep(Duration::from_secs(3)).await;
        unsafe {
            libc::kill(-group, libc::SIGKILL);
        }
        let _ = child.wait().await;
        trace.event(Stage::Interrupted, None);
        return Err(Interrupted { code: 128 + interrupted, detail: format!("{client} {name} interrupted after {}s. Completed setup and user state are retained. Repeat launch for the same agent to resume setup", started.elapsed().as_secs()) }.into());
    };
    if !status.success() {
        trace.event(Stage::SetupFailed, None);
        return Err(format!("{client} {name} failed ({status}) after {}s. {recovery}. Saved state is retained; repeat launch for the same agent after repair", started.elapsed().as_secs()).into());
    }
    eprintln!(
        "SafeYolo {client}: {name} completed ({}s).",
        started.elapsed().as_secs()
    );
    Ok(())
}
