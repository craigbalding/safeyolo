use serde_json::{Value, json};

use crate::RuntimeState;

pub(super) fn current_id(state: &RuntimeState) -> Option<String> {
    let path = super::super::config_path(state).ok()?;
    crate::host_platform::with_config(path, crate::desktop_present::instance_id).ok()
}

pub(super) async fn observe(
    state: &RuntimeState,
    id: &str,
    view: &str,
) -> Result<Value, &'static str> {
    if current_id(state).as_deref() != Some(id) {
        return Err("The approved SafeYOLO instance is unavailable");
    }
    let runtime = state
        .read()
        .map_err(|_| "Runtime state unavailable")?
        .clone();
    match view {
        "instance_status" => Ok(json!({
            "instance_id":id,"version":env!("CARGO_PKG_VERSION"),"build_revision":crate::build_revision(),
            "build_profile":env!("SAFEYOLO_BUILD_PROFILE"),"configuration_revision":runtime.configuration_revision.to_string(),
            "policy_loaded":runtime.policy.is_some(),"agent_api_enabled":runtime.config.agent_api_enabled,
            "listeners":{"admin_bound":runtime.admin_address.is_some(),"events_bound":runtime.operator_event_address.is_some(),
                "configured_agent_listeners":runtime.config.listeners.len(),"configured_ingress_bindings":runtime.config.ingress_bindings.len()}
        })),
        "instance_events" => {
            let health = runtime
                .operator_feed_health
                .lock()
                .map_err(|_| "Event feed health unavailable")?
                .observation();
            Ok(
                json!({"instance_id":id,"listener_bound":runtime.operator_event_address.is_some(),"feed":health}),
            )
        }
        "instance_backlog" => {
            let writer = runtime.audit.clone();
            if !writer.approvals_enabled() {
                return Err("Approval backlog unavailable");
            }
            let policy = runtime
                .policy
                .clone()
                .ok_or("Approval policy unavailable")?;
            let store = writer.approvals().clone();
            let state = state.clone();
            let counts = tokio::task::spawn_blocking(move || {
                store.instance_backlog(&writer, &policy, &state)
            })
            .await
            .map_err(|_| "Instance backlog unavailable")?
            .map_err(|_| "Instance backlog unavailable")?;
            Ok(json!({"instance_id":id,"counts":counts}))
        }
        _ => Err("Unknown instance health view"),
    }
}
