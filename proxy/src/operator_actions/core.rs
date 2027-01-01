//! Core operator-action vocabulary, diagnostic submodules, and config-path
//! resolution retained in `safeyolo-proxy-runtime`. Action request/preview/
//! resolution orchestration lives in `safeyolo-host-lifecycle`.

use std::path::PathBuf;

use serde_json::Value;

use crate::{
    RuntimeState,
    approvals::{Result, invalid},
    host_platform,
};

pub mod diagnostic_lifetime;
pub mod host_health;
pub mod host_inspect;
pub mod service_triage;

pub const DESKTOP_PRESENT: &str = "desktop.present";
pub const WEB_PRESENT: &str = "web.publish";

pub fn config_path(state: &RuntimeState) -> Result<PathBuf> {
    let runtime = state.read().map_err(|_| invalid("runtime unavailable"))?;
    Ok(runtime
        .config
        .native_config_path
        .clone()
        .or_else(|| {
            runtime
                .config
                .native_config_dir
                .as_ref()
                .map(|root| root.join("config.toml"))
        })
        .unwrap_or_else(host_platform::config_path))
}

pub fn diagnostic_action(action: &Value) -> bool {
    matches!(
        action.as_str(),
        Some(service_triage::ACTION | host_health::ACTION | host_inspect::ACTION)
    )
}
