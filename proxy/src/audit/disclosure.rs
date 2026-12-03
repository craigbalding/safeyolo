use serde_json::{Value, json};
// System sources disclose a typed health projection. Never follow references
// or copy arbitrary nested payloads, paths, credentials or policy content.
pub fn system_record(row: &Value, system_categories: &[String]) -> Option<Value> {
    let event = row["event"].as_str()?;
    let category = match event {
        "ops.audit_validation_failed" => "audit_health",
        "ops.resource_condition" => "resource_events",
        _ => return None,
    };
    if !system_categories.iter().any(|c| c == category) {
        return None;
    }
    let mut details = json!({});
    if category == "resource_events" {
        for key in [
            "value",
            "threshold",
            "duration_seconds",
            "peak",
            "suppressed_observations",
            "pid",
            "observed_since",
            "sample_interval_seconds",
            "retained_http_capacity_bytes",
            "minimum_available_bytes",
        ] {
            if row["details"][key].is_number() {
                details[key] = row["details"][key].clone();
            }
        }
        for key in ["state", "condition", "component"] {
            if let Some(value) = row["details"][key].as_str().filter(|s| {
                matches!(
                    *s,
                    "entered"
                        | "worsened"
                        | "recovered"
                        | "continuing"
                        | "proxy_growth"
                        | "capture_backlog"
                        | "audit_backlog"
                        | "memory_pressure"
                        | "host_context"
                        | "coord_backlog"
                        | "coord"
                        | "proxy_cpu"
                        | "storage_headroom"
                        | "nats_backlog"
                        | "capture_drops"
                        | "audit_drops"
                        | "nats_slow_consumers"
                        | "proxy_source"
                        | "traffic_source"
                        | "nats_source"
                        | "capture_source"
                        | "audit_source"
                        | "coord_source"
                        | "storage_source"
                        | "capture_writer"
                        | "audit"
                        | "storage"
                        | "nats"
                        | "retained_traffic"
                        | "proxy"
                )
            }) {
                details[key] = json!(value);
            }
        }
        for key in ["instance_id", "runtime_id", "process_start_identity"] {
            if let Some(value) = row["details"][key].as_str().filter(|s| {
                s.len() <= 128
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_:".contains(&b))
            }) {
                details[key] = json!(value);
            }
        }
        if let Some(owners) = row["details"]["largest_measured_owners"].as_array() {
            details["largest_measured_owners"] = json!(
                owners
                    .iter()
                    .take(9)
                    .filter_map(|owner| {
                        let name = owner["owner"].as_str()?;
                        if !matches!(
                            name,
                            "retained HTTP payload capacity"
                                | "retained WebSocket memory capacity"
                                | "retained WebSocket message records"
                                | "retained flow record storage estimate"
                                | "capture queue owned-byte estimate"
                                | "audit queue owned-byte estimate"
                                | "temporary decoder capacity"
                                | "temporary export capacity"
                                | "in-flight HTTP capture capacity"
                        ) {
                            return None;
                        }
                        Some(json!({"owner":name,"bytes":owner["bytes"].as_u64()?}))
                    })
                    .collect::<Vec<_>>()
            );
        }
        details["diagnosis"] = json!("resources");
        if row["details"]["comparison"] == "below" {
            details["comparison"] = json!("below");
        }
    }
    for key in [
        "available",
        "connected",
        "pending",
        "failed",
        "sequence",
        "last_success_at",
    ] {
        if let Some(value) = row["details"].get(key)
            && (value.is_boolean() || value.is_number() || value.is_null())
        {
            details[key] = value.clone();
        }
    }
    for key in ["state", "source", "component"] {
        if let Some(value) = row["details"][key].as_str()
            && matches!(
                value,
                "running"
                    | "stopped"
                    | "unknown"
                    | "unavailable"
                    | "degraded"
                    | "available"
                    | "nats"
                    | "outbox"
                    | "audit"
                    | "attention"
                    | "projection"
            )
        {
            details[key] = json!(value);
        }
    }
    if let Some(id) = row["details"]["agent_id"].as_str()
        && crate::valid_agent_id(id)
    {
        details["agent_id"] = json!(id);
    }
    let event_id = row["event_id"]
        .as_str()
        .filter(|id| uuid::Uuid::parse_str(id.strip_prefix("evt-").unwrap_or(id)).is_ok());
    Some(
        json!({"source":category,"record":{"event_id":event_id,"event":event,"ts":row["ts"],"details":details},
        "projection":"Selected component-health facts only; references and unselected payload fields are omitted."}),
    )
}

#[cfg(test)]
#[path = "../../component-tests/audit/disclosure.rs"]
mod tests;
