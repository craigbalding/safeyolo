//! Operator rendering of the shared client observations.
pub(crate) use safeyolo_coord_client::client_observations::*;
use serde_json::Value;
pub(crate) fn print(value: &Value) {
    println!(
        "  Client evidence is reported by the launcher or harness. Unreported network attempts, retries and client receipt are unknown."
    );
    if value["run"].is_null() {
        println!("  Current run unknown. Showing retained client events by recorded run.");
    }
    for source in ["guest", "host_supervisor"] {
        let h = &value[source];
        if h["state"] == "unreadable" {
            println!("  Client events ({source}) unreadable");
        }
        if h["evicted"].as_u64().unwrap_or(0) > 0 {
            println!(
                "  Client events ({source}) older records rotated: {}",
                h["evicted"]
            );
        }
        let current = value["run"].as_str();
        let retained = h["previous_run_events"]
            .as_array()
            .into_iter()
            .flatten()
            .chain(h["events"].as_array().into_iter().flatten());
        for e in retained {
            let recorded = e["run"].as_str().unwrap_or("");
            let relation = match current {
                Some(id) if id == recorded => "current run",
                Some(_) => "previous run",
                None => "recorded run",
            };
            println!(
                "  Client {}  {}  {}  {}  auth={}  provider_route={}  run={} ({})  invocation={}  launch={}{}{}",
                source,
                crate::operator_output::timeline_time(&e["at_ms"]),
                e["client"].as_str().unwrap_or(""),
                e["stage"].as_str().unwrap_or(""),
                e["auth"].as_str().unwrap_or("unknown"),
                e["provider_route"].as_str().unwrap_or("unknown"),
                recorded,
                relation,
                e["invocation"].as_str().unwrap_or(""),
                e["launch"].as_str().unwrap_or("unknown"),
                e["backoff_ms"]
                    .as_u64()
                    .map(|n| format!("  backoff={n}ms"))
                    .unwrap_or_default(),
                e["process_exit"]
                    .as_object()
                    .map(|exit| format!(
                        "  local process exit={} signal={}  client terminal receipt unavailable",
                        exit["code"]
                            .as_i64()
                            .map_or_else(|| "unknown".into(), |n| n.to_string()),
                        exit["signal"]
                            .as_i64()
                            .map_or_else(|| "none".into(), |n| n.to_string())
                    ))
                    .unwrap_or_default()
            );
        }
    }
}
