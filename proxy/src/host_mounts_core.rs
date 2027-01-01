//! Core extra-mount state and guest probe helpers retained in
//! `safeyolo-proxy-runtime` (`host_lifecycle_core`, `linux_host::shares`).
//! Interactive `operate` (attach/remove) lives in `safeyolo-host-lifecycle`.

use std::time::Duration;

use serde_json::Value;

use crate::{Error, host_platform};

pub fn recorded(run: &Value) -> Value {
    #[cfg(target_os = "linux")]
    let shares = &run["linux"]["extra_shares"];
    #[cfg(not(target_os = "linux"))]
    let shares = &run["macos"]["extra_shares"];
    shares.clone()
}

pub fn observed(name: &str, run: &Value) -> Value {
    #[cfg(target_os = "linux")]
    {
        let mut shares = recorded(run);
        crate::linux_host::shares::observe(name, run, &mut shares);
        shares
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = name;
        recorded(run)
    }
}

pub async fn guest(name: &str, generation: &str, args: &[&str]) -> Result<Value, Error> {
    #[cfg(target_os = "linux")]
    let child = host_platform::runsc_command(name)?
        .args([
            "exec",
            "--user",
            "0:0",
            "--cwd",
            "/",
            &format!("safeyolo-{generation}"),
            crate::guest_commands::HELPER,
            "extra-mount",
            generation,
        ])
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    #[cfg(not(target_os = "linux"))]
    let child = {
        let command = [
            "sudo",
            "-n",
            crate::guest_commands::HELPER,
            "extra-mount",
            generation,
        ]
        .into_iter()
        .chain(args.iter().copied())
        .map(|part| format!("'{}'", part.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ");
        host_platform::spawn_guest_command_with_output(name, &command, true, false).await?
    };
    let output = tokio::time::timeout(Duration::from_secs(15), child.wait_with_output()).await??;
    if !output.status.success() {
        return Err(format!("guest extra-mount check failed: {}. Live sharing requires the current safeyolo-guest helper; prepare it on an explicit future stop/start if missing. This command did not restart the sandbox", String::from_utf8_lossy(&output.stderr)).into());
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}
