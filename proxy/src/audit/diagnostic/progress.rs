//! Keep a live observation separate from retained progress. A quiet snapshot
//! can outlive the request, and protocol EOF says nothing about a client turn.
use super::identifier;
use serde_json::{Value, json};
use std::sync::LazyLock;

static RULES: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("progress.json")).expect("shipped request progress rules")
});

fn result(id: &str) -> Value {
    let mut item = RULES[id].clone();
    item["id"] = json!(id);
    item["service_recovery"] = json!(false);
    item["client_receipt"] = json!("unknown");
    item["application_completion"] = json!("unknown");
    item
}

/// A single current traffic row, never joined to historical audit data.
pub fn pending(flow: &Value) -> Option<Value> {
    if flow["state"] != "pending" || !flow["ended"].is_null() || !flow["websocket"].is_null() {
        return None;
    }
    let id = if flow["response_head_observed"].is_number() && flow["response_completed"].is_null() {
        "pending.body"
    } else if flow["response_head_observed"].is_null() && flow["send_started"] == true {
        "pending.headers"
    } else if flow["send_started"] == false && flow["upstream"].is_object() {
        "pending.connection"
    } else {
        "pending.request"
    };
    let mut item = result(id);
    item["source"] = json!("live_traffic");
    item["request_id"] = json!(identifier(&flow["id"])?);
    item["agent"] = json!(identifier(&flow["agent"])?);
    item["sandbox_run_id"] = json!(identifier(&flow["sandbox_run_id"]));
    item["started"] = json!(flow["started"].as_f64());
    Some(item)
}

fn terminal(row: &Value) -> Option<&'static str> {
    match (
        row["upstream_protocol"].as_str(),
        row["downstream_body"].as_str(),
    ) {
        (_, Some("released_before_eof")) => Some("response.downstream_released"),
        (Some("aborted"), _) => Some("response.aborted"),
        (_, Some("body_error")) => Some("response.body_error"),
        (Some("complete"), Some("complete")) => (row["prepared_status"] == 200
            && row["upstream_status"] == 200
            && row["upstream_body_bytes"] == 0
            && row["downstream_body_bytes"] == 0)
            .then_some("response.empty"),
        _ => Some("unresolved.progress"),
    }
}

pub(super) fn evaluate(rows: &[&Value], mut conflict: bool) -> Option<Value> {
    let mut waiting = None;
    let mut end = None;
    let mut flow = None;
    for &row in rows {
        match row["source"].as_str() {
            Some("traffic.response_progress") if row["phase"] == "terminal" => {
                conflict |= end.replace(row).is_some();
            }
            Some("traffic.response_progress") => conflict |= waiting.replace(row).is_some(),
            Some("traffic.flow") => conflict |= flow.replace(row).is_some(),
            _ => conflict = true,
        }
    }
    // The audit reader can visit rotated files in reverse order.
    let consolidated = flow.filter(|row| row["phase"] == "terminal");
    let end = end.or(consolidated);
    let row = end.or(waiting)?;
    if let (Some(first), Some(last)) = (waiting, end) {
        conflict |= ["elapsed_ms", "upstream_body_bytes", "downstream_body_bytes"]
            .iter()
            .any(|field| first[*field].as_u64() > last[*field].as_u64())
            || first["headers_unix_ms"] != last["headers_unix_ms"];
    }
    if let Some(flow) = flow {
        conflict |= flow["finding"] == "failure"
            || flow["upstream_status"] != row["upstream_status"]
            || (!row["prepared_status"].is_null()
                && row["prepared_status"] != flow["prepared_status"]);
    }
    let id = if conflict {
        "conflict.progress"
    } else if let Some(last) = end {
        terminal(last)?
    } else if row["upstream_body_bytes"] == 0 {
        "waiting.body"
    } else {
        "waiting.stream"
    };
    let mut item = result(id);
    item["ts"] = row["ts"].clone();
    item["source"] = row["source"].clone();
    if !conflict {
        for field in [
            "prepared_status",
            "upstream_status",
            "upstream_protocol",
            "downstream_body",
            "upstream_body_bytes",
            "downstream_body_bytes",
            "last_progress_age_ms",
        ] {
            item[field] = row[field].clone();
        }
    }
    Some(item)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_stage_requires_a_live_exchange_and_never_uses_payloads() {
        let mut row = json!({
            "state":"pending", "id":"req-a", "agent":"alice", "sandbox_run_id":"s",
            "send_started":false, "url":"private", "error":"private"
        });
        assert_eq!(pending(&row).unwrap()["id"], "pending.request");
        row["upstream"] = json!({"route":"parent","target":"private"});
        assert_eq!(pending(&row).unwrap()["id"], "pending.connection");
        row["send_started"] = json!(true);
        assert_eq!(pending(&row).unwrap()["id"], "pending.headers");
        row["response_head_observed"] = json!(6.0);
        let stage = pending(&row).unwrap();
        assert_eq!(stage["id"], "pending.body");
        assert_eq!(stage["sandbox_run_id"], "s");
        assert_eq!(stage["service_recovery"], false);
        assert!(!stage.to_string().contains("private"));
        row["state"] = json!("incomplete");
        assert!(pending(&row).is_none());
        row["state"] = json!("pending");
        row["ended"] = json!(8.0);
        assert!(pending(&row).is_none());
    }
}
