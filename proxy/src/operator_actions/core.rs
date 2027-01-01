//! Core operator-action vocabulary, diagnostic submodules, and config-path
//! resolution retained in `safeyolo-proxy-runtime`. Action request/preview/
//! resolution orchestration lives in `safeyolo-host-lifecycle`.

use std::path::PathBuf;

use serde_json::{Value, json};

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

/// Project only nonsecret execution facts from the reconciled canonical result.
pub fn agent_result(result: &Value) -> Value {
    let expires_at = result
        .get("expires_at")
        .unwrap_or(&result["issued_access"]["expires_at"]);
    let mut view = json!({"status":result["status"],"presentation":result["presentation"],
        "preview_active":result["preview_active"],"reused":result["reused"],
        "expires_at":expires_at,"diagnostic":result["diagnostic"]});
    if let Some(diagnostic) = view["diagnostic"].as_object_mut() {
        diagnostic.remove("operator_details");
    }
    if result["status"] == "started"
        && expires_at
            .as_str()
            .and_then(crate::policy::parse_expiry)
            .is_some_and(|expiry| time::OffsetDateTime::now_utc() >= expiry)
    {
        view["status"] = json!("expired");
    }
    view
}

pub fn mark_execution_interrupted(result: &mut Value) {
    result["status"] = json!("outcome_unknown");
    result["diagnostic"] = json!({"code":"preview_execution_interrupted","message":"Inspect the preview and guest before a new request. SafeYolo did not replay the recovered decision.","graph":"triage-desktop-preview"});
}
