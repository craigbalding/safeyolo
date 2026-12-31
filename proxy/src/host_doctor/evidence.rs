//! Keep a bounded, content-free view even if the proxy cannot respond.
use super::{recovery::row, *};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};

fn recent_traffic(path: &Path, capture: bool) -> Result<Value, Error> {
    const RECENT: u64 = 256 * 1024;
    // Search farther only for a requested evidence bundle. Do not retain
    // unrelated older traffic, or depend on a working proxy to read it.
    let limit = if capture { 4 * 1024 * 1024 } else { RECENT };
    let Some((mut file, meta)) = safeyolo_coord_client::state_files::open_state(path)? else {
        return Ok(json!({"state":"missing"}));
    };
    let start = meta.len().saturating_sub(limit);
    let recent = meta.len().saturating_sub(RECENT);
    // Look behind one byte so an aligned record is never discarded.
    let offset = start.saturating_sub(1);
    file.seek(SeekFrom::Start(offset))?;
    let mut tail = BufReader::new(file.take(meta.len() - offset));
    let mut position = offset;
    if start > 0 {
        position += tail.skip_until(b'\n')? as u64;
    }
    let mut first_recent = 0;
    let mut invalid = 0;
    let mut history = std::collections::BTreeMap::new();
    let mut rows = 0;
    let mut observations = safeyolo_audit_log::diagnostic::Observations::default();
    for line in tail.split(b'\n') {
        let bytes = line?;
        let older = position < recent;
        position += bytes.len() as u64 + 1;
        let Some(event) = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|line| safeyolo_proxy::audit::parse_record(line).ok())
        else {
            invalid += 1;
            continue;
        };
        rows += 1;
        // Last recorded transition per condition in this file, never a live check.
        let d = &event["details"];
        let condition = match event["event"].as_str() {
            Some("ops.policy_error") if d["native_watcher"] == "failed" => Some("policy_reload"),
            Some("ops.resource_condition")
                if matches!(
                    d["state"].as_str(),
                    Some("entered" | "continuing" | "worsened" | "recovered")
                ) =>
            {
                d["condition"].as_str().filter(|name| {
                    matches!(
                        *name,
                        "memory_pressure"
                            | "proxy_growth"
                            | "storage_headroom"
                            | "audit_backlog"
                            | "capture_backlog"
                            | "coord_backlog"
                            | "nats_backlog"
                            | "proxy_cpu"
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
                    )
                })
            }
            _ => None,
        };
        if let Some(condition) = condition
            && let Some(runtime) = d["runtime_id"].as_str().filter(|s| {
                !s.is_empty()
                    && s.len() <= 128
                    && s.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
            })
        {
            let state = if condition == "policy_reload" {
                "failed"
            } else {
                d["state"].as_str().expect("checked state")
            };
            history.insert(
                condition.to_owned(),
                json!({"state":state,"runtime_id":runtime,"ts":event["ts"]}),
            );
        }
        if event["request_id"]
            .as_str()
            .is_some_and(safeyolo_coord_client::request_ids::valid_request_id)
        {
            observations.push(&event);
            if older {
                first_recent = observations.facts().len();
            }
        }
    }
    let diagnoses = observations.diagnoses();
    let traffic = observations.into_recent_facts(first_recent);
    Ok(
        json!({"state":if invalid>0 {"partial"} else {"read"},"source":"current audit file",
        "prefix_omitted":start>0,"valid_rows":rows,"recorded_conditions":history,"invalid_rows":invalid,"traffic":traffic,"diagnoses":diagnoses,
        "recent_bytes":RECENT,"diagnosis_search_bytes":limit}),
    )
}

pub(super) fn audit(report: &Value, capture: bool) -> Value {
    let logs = &row(report, Check::Logs)["details"];
    let mut audit = match logs["path"].as_str() {
        Some(path) => recent_traffic(Path::new(path), capture)
            .unwrap_or_else(|_| json!({"state":"unavailable"})),
        None if logs["enabled"] == false => json!({"state":"disabled"}),
        None => json!({"state":"unavailable"}),
    };
    let notice = match audit["state"].as_str() {
        Some("partial") => {
            "Some audit rows could not be read. Preserve the current file and check the recorded history for gaps."
        }
        Some("disabled") => {
            "Audit logging is disabled. Check the client for evidence of the affected request."
        }
        Some("missing") => {
            "The current audit file is missing. Check the configured location and retained files."
        }
        Some("unavailable") => {
            "Audit history is unavailable. Check the configured path and read permissions."
        }
        _ if audit["prefix_omitted"] == true
            && audit["diagnoses"].as_array().is_none_or(Vec::is_empty) =>
        {
            "Only recent audit records were searched. For an older request, use logs request with a larger --lines value."
        }
        _ => return audit,
    };
    audit["notice"] = json!(notice);
    audit
}

// Copy only selected observations. Raw report details can include flow data,
// command lines, environment, approval records and diagnostic error text.
pub(super) fn evidence(report: &Value) -> Value {
    let checks = report["checks"].as_array().into_iter().flatten().map(|check| {
        let mut selected = json!({"id":check["id"],"name":check["name"],"status":check["status"]});
        let details = &check["details"];
        match check["id"].as_str().and_then(Check::from_id) {
            Some(Check::Agents | Check::Pipeline | Check::Sandbox) => {
                if details["responsive"].is_boolean() {
                    selected["responsive"] = details["responsive"].clone();
                }
                if let Some(agents) = details["agents"].as_array() {
                    selected["agents"] = json!(agents.iter().map(|agent| {
                        if check["id"] == Check::Sandbox.id() {
                            return json!({"agent":agent["agent"], "run_id":agent["run_id"],
                                "runtime_state":agent["runtime_state"], "host_socket":agent["host_socket"],
                                "relay_listener":agent["relay_listener"], "relay_failure":agent["relay_failure"],
                                "relay_recovery":agent["relay_recovery"],"failure_state":agent["failure_state"],"recovery_state":agent["recovery_state"],
                                "failure_at":agent["failure_at"].as_f64(),"recovery_at":agent["recovery_at"].as_f64(),"recording":agent["recording"]});
                        }
                        json!({"agent":agent.get("agent").unwrap_or(&agent["name"]).as_str(),
                            "runtime_state":agent["runtime_state"].as_str(), "verdict":agent["verdict"].as_str(),
                            "probe_outcome":agent["probe_outcome"].as_str(), "probe_status":agent["probe_status"].as_u64(), "request_id":agent["request_id"].as_str()})
                    }).collect::<Vec<_>>());
                }
            }
            Some(Check::Traffic) if details["pending"].is_array() => {
                selected["count"] = json!(details["count"].as_u64());
                selected["pending"] = details["pending"].clone();
            }
            Some(Check::Resources) => {
                for key in ["available_bytes","host_available_bytes","rss_bytes","fd_count","fd_soft_limit","fd_count_truncated","fd_limit_reached"] {
                    if details[key].is_boolean() || details[key].is_u64() {
                        selected[key] = details[key].clone();
                    }
                }
            }
            Some(Check::Coord) => {
                selected["recorded_process"] = json!(details["recorded_process"].as_str().filter(|s|
                    matches!(*s, "matching" | "absent" | "unknown")));
                selected["endpoint_matches_saved"] = json!(details["endpoint_matches_saved"].as_bool());
                selected["jetstream_disabled"] = json!(details["jetstream_disabled"].as_bool());
                selected["broker_response"] = json!(details["broker_response"].as_str().filter(|s|
                    matches!(*s, "responded" | "timeout" | "unavailable" | "unverified")));
                selected["local_connection"] = json!(details["local_connection"].as_str().filter(|s|
                    matches!(*s, "Connected" | "Disconnected" | "Pending")));
            }
            Some(Check::ActivePolicy) => {
                selected["saved_matches_active"] = json!(details["saved_matches_active"].as_bool());
                selected["saved_status"] = json!(details["saved_status"].as_str().filter(|s|
                    matches!(*s, "active" | "saved_unreadable" | "saved_differs")));
                for field in ["unavailable_feeds","stale_feeds"] {
                    selected[field] = json!(details[field].as_u64());
                }
            }
            Some(Check::Process) => selected["pid"] = json!(details["pid"].as_u64()),
            Some(Check::Admin) if details["failure"].is_string() => selected["failure"] = details["failure"].clone(),
            Some(Check::Admin) => {
                if let Some(ack) = details["listener_update_acknowledged"].as_bool() {
                    selected["listener_update_acknowledged"] = json!(ack);
                }
                selected["runtime_id"] = json!(details["instance_id"].as_str().filter(|id|
                    id.len()==32 && id.bytes().all(|c| c.is_ascii_hexdigit())));
            }
            Some(Check::Logs | Check::Flows | Check::Approvals) => {
                for key in ["count","bytes","free_bytes","enabled","exists"] {
                    if details[key].is_boolean() || details[key].is_u64() {
                        selected[key] = details[key].clone();
                    }
                }
            }
            _ => {}
        }
        selected
    }).collect::<Vec<_>>();
    json!({"schema_version":2,"audit":report["audit"],"observed_at":report["observed_at"],"build":report["build"],
        "root":report["root"],"config":report["config"],"checks":checks,"verdict":report["verdict"],
        "proposed_action":report["troubleshooting"]["action"]})
}
