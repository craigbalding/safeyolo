//! Observations that inform troubleshooting without authorizing recovery.
use super::{Check, check, text};
use serde_json::{Value, json};
use std::path::Path;

pub(super) fn active_policy(checks: &mut Vec<Value>, value: &Value, command: &str) {
    // Managed lists apply on_stale themselves. A named check can have a
    // narrower freshness window, so report snapshot state only.
    let mut unavailable = 0;
    let mut stale = 0;
    for list in value["list_files"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
    {
        let snapshot = &list["active_snapshot"];
        unavailable += usize::from(snapshot["unavailable"] == true);
        stale += usize::from(snapshot["stale"] == true);
    }
    for source in value["feed_sources"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
    {
        let snapshot = &source["active_snapshot"];
        unavailable += usize::from(snapshot.is_null() || snapshot["withdrawn"] == true);
        stale += usize::from(source["stale"] == true);
    }
    let same = value["saved_matches_active"].as_bool();
    let (mut status, message) = match (same, value["status"].as_str()) {
        (Some(false), Some("saved_unreadable")) => {
            ("warn", "The proxy cannot read saved policy inputs")
        }
        (Some(false), _) => (
            "warn",
            "Saved policy differs from the policy serving requests",
        ),
        (Some(true), _) => ("pass", "Saved and active policy match"),
        _ => ("unknown", "Could not compare saved and active policy"),
    };
    let mut next = format!(
        "Inspect {command} policy show and check the saved inputs before applying changes."
    );
    let mut message = message.to_owned();
    if unavailable + stale > 0 {
        if status == "pass" {
            status = "warn";
        }
        message.push_str(&format!(
            ". Active feed references: {unavailable} unavailable, {stale} stale."
        ));
        next.push_str(&format!(
            " Check {command} policy feeds status for accepted snapshots and refresh failures."
        ));
    }
    check(
        checks,
        Check::ActivePolicy,
        status,
        message,
        if status == "pass" { "" } else { &next },
        json!({"saved_matches_active":same,"saved_status":value["status"],
            "unavailable_feeds":unavailable,"stale_feeds":stale}),
    );
}

fn proxy_sample(record: &Value) -> Option<Value> {
    let (pid, token) = safeyolo_proxy::host_lifecycle::service_process::identity(record).ok()?;
    // The limit belongs to the proxy, not the CLI or its shell. Read it
    // before the sampler's final process identity check.
    #[cfg(target_os = "linux")]
    let limit = std::fs::read_to_string(format!("/proc/{pid}/limits"))
        .ok()
        .and_then(|s| {
            s.lines().find_map(|line| {
                line.strip_prefix("Max open files")?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
        });
    #[cfg(target_os = "macos")]
    let limit: Option<u64> = None;
    let mut sample = safeyolo_proxy::operator_stats::process::sample(pid as u32);
    if sample["start_identity"] != token {
        return None;
    }
    sample["fd_soft_limit"] = json!(limit);
    Some(sample)
}

fn fd_limit_reached(sample: &Value) -> Option<bool> {
    let count = sample["fd_count"].as_u64()?;
    let limit = sample["fd_soft_limit"].as_u64()?;
    if count >= limit {
        Some(true)
    } else {
        (sample["fd_count_truncated"] == false).then_some(false)
    }
}

pub(super) fn resources(
    checks: &mut Vec<Value>,
    config: &safeyolo_proxy::Config,
    record: Option<&Value>,
    command: &str,
) {
    use safeyolo_proxy::operator_stats::process;
    let storage = process::storage(&config.data_dir());
    let host = process::context();
    let sample = record.and_then(proxy_sample).unwrap_or_default();
    let count = sample["fd_count"].as_u64();
    let limit = sample["fd_soft_limit"].as_u64();
    let reached = fd_limit_reached(&sample);
    let mut message = format!(
        "Data filesystem free bytes: {}",
        text(&storage["available_bytes"])
    );
    if cfg!(target_os = "linux") {
        message.push_str(&format!(
            ". Host available memory in bytes: {}",
            text(&host["host_available_bytes"])
        ));
    }
    if record.is_some() {
        let qualifier = if sample["fd_count_truncated"] == true {
            "at least "
        } else {
            ""
        };
        message.push_str(&format!(
            ". Proxy RSS in bytes: {}. Open descriptors: {qualifier}{} (soft limit {})",
            text(&sample["rss_bytes"]),
            text(&sample["fd_count"]),
            text(&sample["fd_soft_limit"])
        ));
    } else {
        message.push_str(". No verified proxy to sample.");
    }
    let status = if reached == Some(true) {
        message.push_str(". Sampled count reached the soft limit.");
        "warn"
    } else if storage["available_bytes"].as_u64().is_none_or(|n| n == 0)
        || (cfg!(target_os = "linux")
            && (host["host_available_bytes"].as_u64().is_none_or(|n| n == 0)
                || (record.is_some() && reached.is_none())))
        || (record.is_some() && (sample["rss_bytes"].is_null() || count.is_none()))
    {
        "warn"
    } else {
        "pass"
    };
    check(
        checks,
        Check::Resources,
        status,
        message,
        &format!(
            "Inspect {command} resources and {command} logs --event ops.resource_condition for changes over time."
        ),
        json!({"available_bytes":storage["available_bytes"],"host_available_bytes":host["host_available_bytes"],
            "pid":sample["pid"],"rss_bytes":sample["rss_bytes"],"fd_count":count,"fd_soft_limit":limit,
            "fd_count_truncated":sample["fd_count_truncated"],"fd_limit_reached":reached}),
    );
}

fn sandbox(_root: &Path, agent: &Value) -> Value {
    let run = agent["run_id"].as_str().filter(|id| !id.is_empty());
    // The lifecycle attachment check is skipped when ownership is unknown.
    let attachment = agent["proxy_attachment"]["state"]
        .as_str()
        .filter(|state| matches!(*state, "ready" | "absent"))
        .unwrap_or("unknown");
    let row = json!({"agent":agent["name"], "run_id":run, "runtime_state":agent["runtime_state"],
        "host_socket":attachment,
        "relay_listener":"unavailable", "guest_network":"unverified"});
    #[cfg(target_os = "linux")]
    let mut row = row;
    #[cfg(target_os = "linux")]
    if let Some(name) = agent["name"].as_str() {
        let relay = if matches!(
            agent["runtime_state"].as_str(),
            Some("running" | "starting")
        ) && run.is_some()
        {
            safeyolo_host_lifecycle::host_commands::guest_relay::observe(
                &_root.join("agents").join(name).join("status"),
                run,
            )
        } else {
            json!({"listener":{"state":"unknown_run"}})
        };
        let listener = &relay["listener"];
        row["relay_listener"] = listener
            .get("outcome")
            .unwrap_or(&listener["state"])
            .clone();
        row["recording"] = relay["recording"].clone();
        row["failure_state"] = relay["last_failure"]["state"].clone();
        row["recovery_state"] = relay["last_recovery"]["state"].clone();
        row["relay_failure"] = relay["last_failure"]["stage"].clone();
        row["relay_recovery"] = match relay["last_recovery"]["state"].as_str() {
            Some("observed") => json!(true),
            Some("unobserved") => json!(false),
            _ => Value::Null,
        };
        row["failure_at"] = relay["last_failure"]["observed_at"].clone();
        row["recovery_at"] = relay["last_recovery"]["observed_at"].clone();
    }
    row
}

pub(super) fn sandboxes(checks: &mut Vec<Value>, root: &Path, observed: &Value, command: &str) {
    let Some(agents) = observed["agents"].as_array() else {
        return;
    };
    let mut rows = Vec::new();
    let mut warnings = Vec::new();
    let mut next = Vec::new();
    let probes = checks
        .iter()
        .find(|r| r["id"] == Check::Pipeline.id())
        .and_then(|r| r["details"]["agents"].as_array());
    for agent in agents.iter().filter(|a| a["runtime_state"] != "stopped") {
        let mut row = sandbox(root, agent);
        if row["host_socket"] == "unknown"
            && let Some(probe) =
                probes.and_then(|items| items.iter().find(|p| p["agent"] == row["agent"]))
            && let Some(outcome) = probe["probe_outcome"].as_str()
        {
            row["host_socket"] = json!(outcome);
        }
        let unverified = !matches!(row["runtime_state"].as_str(), Some("running" | "starting"))
            || row["run_id"].is_null();
        let problem = if unverified {
            Some("sandbox run or control unverified".to_owned())
        } else if !matches!(row["host_socket"].as_str(), Some("ready" | "responded")) {
            Some(format!("host socket {}", text(&row["host_socket"])))
        } else if row["recording"] == "impaired" {
            Some("guest relay recording impaired".to_owned())
        } else if cfg!(target_os = "linux") && row["relay_listener"] != "listening" {
            Some(format!(
                "guest relay listener record {}",
                text(&row["relay_listener"])
            ))
        } else if ["failure_state", "recovery_state"]
            .iter()
            .any(|key| matches!(row[*key].as_str(), Some("unreadable" | "invalid")))
        {
            Some("guest relay history incomplete".to_owned())
        } else if let Some(stage) = row["relay_failure"].as_str() {
            let recovery = if row["relay_recovery"] == true {
                " A connection recovery was also recorded."
            } else {
                ""
            };
            Some(format!(
                "guest relay recorded a failure at {stage}.{recovery}"
            ))
        } else {
            None
        };
        if let Some(problem) = problem {
            warnings.push(format!("{}: {problem}", text(&row["agent"])));
            if let Some(name) = row["agent"].as_str() {
                next.push(format!(
                    "{command} agent diagnostics {}",
                    safeyolo_proxy::host_lifecycle::shell_quote(name)
                ));
            }
        }
        rows.push(row);
    }
    if rows.is_empty() {
        return;
    }
    let status = if warnings.is_empty() { "pass" } else { "warn" };
    warnings.push(
        "Host socket probes and retained relay records do not verify current guest networking."
            .to_owned(),
    );
    check(
        checks,
        Check::Sandbox,
        status,
        warnings.join(" "),
        &next.join("; "),
        json!({"agents":rows}),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_lower_bound_cannot_establish_headroom() {
        let mut sample = json!({"fd_count":16384,"fd_count_truncated":true,"fd_soft_limit":32768});
        assert_eq!(fd_limit_reached(&sample), None);
        sample["fd_soft_limit"] = json!(16384);
        assert_eq!(fd_limit_reached(&sample), Some(true));
        sample["fd_count_truncated"] = json!(false);
        sample["fd_count"] = json!(42);
        assert_eq!(fd_limit_reached(&sample), Some(false));
        sample["fd_count"] = Value::Null;
        assert_eq!(fd_limit_reached(&sample), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn guest_relay_observations_require_the_live_run_and_stay_separate_from_host_checks() {
        let dir = tempfile::tempdir().unwrap();
        let status = dir.path().join("agents/alice/status");
        std::fs::create_dir_all(&status).unwrap();
        let mut agent = json!({"name":"alice","run_id":"a","runtime_state":"running",
            "proxy_attachment":{"state":"ready"}});
        let record = json!({"generation":"a","stage":"listen","outcome":"failed","observed_at":1.0,
            "pid":42,"euid":1000,"port":8080,"errno":98,"untrusted":"omit"});
        std::fs::write(status.join("guest-proxy-listener.json"), record.to_string()).unwrap();
        let row = sandbox(dir.path(), &agent);
        assert_eq!(row["relay_listener"], "failed");
        assert_eq!(row["host_socket"], "ready");
        assert_eq!(row["guest_network"], "unverified");
        assert!(!row.to_string().contains("omit"));
        std::fs::write(status.join("guest-proxy-recovery.json"), "invalid").unwrap();
        let row = sandbox(dir.path(), &agent);
        assert_eq!(row["recovery_state"], "unreadable");
        assert!(row["relay_recovery"].is_null());
        agent["run_id"] = json!("b");
        assert_eq!(
            sandbox(dir.path(), &agent)["relay_listener"],
            "different_run"
        );
        agent["runtime_state"] = json!("degraded");
        agent["run_id"] = json!("a");
        assert_eq!(sandbox(dir.path(), &agent)["relay_listener"], "unknown_run");
    }
}
