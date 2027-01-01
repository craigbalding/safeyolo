//! Core VM incident settings and path helpers retained in
//! `safeyolo-proxy-runtime` (`native_config`, `host_platform`). Retained
//! incident reading and audit delivery live in `safeyolo-host-lifecycle`.

use std::{
    fs,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::Error;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub context_bytes: usize,
    pub incident_bytes: usize,
    pub retain_count: usize,
    pub retain_seconds: u64,
    pub retain_bytes: u64,
    pub probe_seconds: u64,
    pub progress_timeout_seconds: u64,
    pub capture_seconds: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            context_bytes: 1048576,
            incident_bytes: 4194304,
            retain_count: 8,
            retain_seconds: 604800,
            retain_bytes: 67108864,
            probe_seconds: 10,
            progress_timeout_seconds: 30,
            capture_seconds: 5,
        }
    }
}

impl Settings {
    pub fn validate(&self) -> Result<(), Error> {
        if self.context_bytes == 0
            || self.incident_bytes < self.context_bytes
            || self.retain_count == 0
            || self.retain_seconds == 0
            || self.probe_seconds == 0
            || self.progress_timeout_seconds == 0
            || self.capture_seconds == 0
            || self.retain_bytes.saturating_sub(self.incident_bytes as u64) < 2 * 1024 * 1024
        {
            return Err("vm_incidents limits must be positive; incident_bytes must cover context_bytes; retain_bytes must cover one incident plus 2 MiB of bounded structured evidence".into());
        }
        Ok(())
    }
}

pub fn directory(root: &Path, agent_id: &str) -> Result<PathBuf, Error> {
    if !crate::desktop_present::valid_agent_id(agent_id) {
        return Err("invalid incident subject identity".into());
    }
    Ok(root.join("data/vm-incidents").join(agent_id))
}

pub fn instance(root: &Path) -> Result<String, Error> {
    Ok(fs::read_to_string(root.join("data/instance_id"))?
        .trim()
        .to_owned())
}
