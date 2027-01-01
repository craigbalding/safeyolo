//! Core proxy-ownership and config-path helpers retained in
//! `safeyolo-proxy-runtime` (`policy_setup`, `signals`). Full CLI host command
//! dispatch and proxy start/stop orchestration live in `safeyolo-host-lifecycle`.

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::{Error, host_lifecycle, host_platform};

pub fn normalize_config_path(config: &Path) -> Result<PathBuf, Error> {
    let parent = config
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_owned();
    let parent = if parent.is_absolute() {
        parent
    } else {
        std::env::current_dir()?.join(parent)
    };
    Ok(parent.join(config.file_name().ok_or("configuration has no filename")?))
}

pub fn process_path() -> PathBuf {
    host_platform::config_dir().join("data/proxy-process.json")
}

pub fn owned_proxy() -> Result<Option<Value>, Error> {
    let Some(record) = crate::guest_commands::read_state(&process_path())? else {
        return Ok(None);
    };
    if !host_lifecycle::service_process::same_process(&record)? {
        return Ok(None);
    }
    let binaries = crate::guest_acquisition::retained_host_binaries(
        &host_platform::config_dir(),
        "safeyolo-proxy",
    )?;
    let (pid, _) = host_lifecycle::service_process::identity(&record)?;
    if !binaries.iter().any(|binary| {
        host_platform::process_has_config_path(
            i64::from(pid),
            binary,
            &host_platform::config_path(),
        )
    }) {
        return Err("proxy ownership is unverified. No proxy was signalled".into());
    }
    Ok(Some(record))
}

pub fn proxy_live() -> bool {
    owned_proxy().is_ok_and(|record| record.is_some())
}
