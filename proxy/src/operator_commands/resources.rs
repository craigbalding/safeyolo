//! Human summary of the same resource document used by structured readers.
use super::*;
fn size(value: &Value) -> String {
    let Some(bytes) = value.as_u64() else {
        return "unavailable".into();
    };
    let units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024. && unit < units.len() - 1 {
        value /= 1024.;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", units[unit])
    }
}
fn show_size(label: &str, value: &Value) {
    println!("{label}: {}", size(value));
}
pub(super) fn show_disclosure_categories(grant: &Value) {
    let scope = grant.get("diagnostics").unwrap_or(grant);
    for category in scope["system_categories"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        let meaning = match category {
            "resource_summary" => {
                "Instance resource summary: process and queue totals and bounded recent history across this instance; peer destinations are excluded."
            }
            "resource_detail" => {
                "Selected agents' retained data: owners and destinations/paths for the agents and runs shown above."
            }
            "resource_instance_detail" => {
                "All agents in this instance: retained data owners, destinations/paths and broker stream/consumer detail. This includes peers outside the selected agents."
            }
            "resource_events" => {
                "Historical resource conditions: sanitized system events within the selected time window."
            }
            _ => continue,
        };
        println!("  {meaning}");
    }
}
pub(super) fn summary(value: &Value) {
    use crate::{cli_spec, operator_output::text};
    let host = &value["host_context"];
    let memory = host["host_total_bytes"]
        .as_u64()
        .zip(host["host_available_bytes"].as_u64())
        .map(|(total, available)| {
            cli_spec::template(
                "resources",
                "memory",
                &[
                    ("used", &size(&json!(total.saturating_sub(available)))),
                    ("total", &size(&json!(total))),
                ],
            )
        })
        .unwrap_or_else(|| "unavailable".into());
    let cpu = value["last_observed_interval"]["host_cpu_percent"]
        .as_f64()
        .map(|value| format!("{value:.0}% observed"))
        .or_else(|| {
            value["last_observed_interval"]["proxy_cpu_percent_one_core"]
                .as_f64()
                .map(|value| {
                    cli_spec::template("resources", "cpu_proxy", &[("cpu", &format!("{value:.0}"))])
                })
        })
        .unwrap_or_else(|| "unavailable".into());
    let storage = if value["storage"]["available_bytes"].is_u64() {
        cli_spec::template(
            "resources",
            "available",
            &[("value", &size(&value["storage"]["available_bytes"]))],
        )
    } else {
        "unavailable".into()
    };
    let queued = value["queued_work"]
        .as_u64()
        .map(|count| cli_spec::template("resources", "observed", &[("value", &count.to_string())]))
        .unwrap_or_else(|| "unavailable".into());
    println!(
        "{}",
        cli_spec::template(
            "resources",
            "summary",
            &[
                ("memory", &memory),
                ("cpu", &cpu),
                ("storage", &storage),
                ("queued", &queued)
            ]
        )
    );
    println!(
        "{}",
        cli_spec::template(
            "resources",
            "sample",
            &[
                ("source", "selected proxy's native host sampler"),
                ("sampled_at", &text(&value["sampled_at"]))
            ]
        )
    );
    if let Some(scope) = host["boundary"].as_str() {
        println!(
            "{}",
            cli_spec::template("resources", "boundary", &[("scope", scope)])
        );
    }
}
pub(super) fn show(value: &Value) {
    use crate::operator_output::field;
    println!("Resource diagnosis for the selected instance");
    field("Instance", &value["instance_id"]);
    field("Runtime", &value["runtime_id"]);
    field("Sample time", &value["sampled_at"]);
    field("Proxy PID", &value["proxy_process"]["pid"]);
    field("Build", &value["build_revision"]);
    if let Some(owner) = value["findings"]
        .as_array()
        .and_then(|owners| owners.first())
        .filter(|owner| owner["bytes"].as_u64().unwrap_or(0) > 0)
    {
        println!(
            "Largest measured owner: {} ({}).",
            safe(text(&owner["owner"])),
            size(&owner["bytes"])
        );
    }
    show_size("Proxy RSS", &value["proxy_process"]["rss_bytes"]);
    show_size("NATS RSS", &value["nats"]["process"]["rss_bytes"]);
    field("NATS monitoring", &value["nats"]["status"]);
    field("NATS version", &value["nats"]["version"]);
    field(
        "Proxy CPU (last observed interval, percent of one core)",
        &value["last_observed_interval"]["proxy_cpu_percent_one_core"],
    );
    show_size(
        "Instance filesystem available",
        &value["storage"]["available_bytes"],
    );
    show_size(
        "Retained HTTP capacity",
        &value["retained_traffic"]["http_owned_capacity_bytes"],
    );
    show_size(
        "Retained WebSocket memory capacity",
        &value["retained_traffic"]["websocket_owned_capacity_bytes"],
    );
    show_size(
        "Retained WebSocket disk",
        &value["retained_traffic"]["websocket_disk_bytes"],
    );
    show_size(
        "Retained WebSocket message records",
        &value["retained_traffic"]["websocket_message_record_capacity_bytes"],
    );
    show_size(
        "Retained flow records (estimate)",
        &value["retained_traffic"]["flow_record_storage_bytes_estimate"],
    );
    field(
        "Capture queued records",
        &value["capture_writer"]["queue"]["queued_records"],
    );
    show_size(
        "Capture queued body capacity",
        &value["capture_writer"]["queue"]["queued_body_capacity_bytes"],
    );
    println!("Largest measured retained payload owners:");
    for row in value["retained_traffic"]["contributors"]
        .as_array()
        .into_iter()
        .flatten()
        .take(10)
    {
        println!(
            "  {} {}: {} HTTP capacity; {} WebSocket memory; {} disk; {} retained flows",
            safe(text(&row["agent"])),
            safe(text(&row["endpoint"])),
            size(&row["http_owned_capacity_bytes"]),
            size(&row["websocket_owned_capacity_bytes"]),
            size(&row["websocket_disk_bytes"]),
            row["flows"]
        );
    }
    if value["retained_traffic"]["status"] != "observed" {
        field(
            "Retention observation",
            &value["retained_traffic"]["status"],
        );
    }
    for note in value["interpretation"].as_array().into_iter().flatten() {
        println!("{}", safe(text(note)));
    }
    field("Next action", &value["next_action"]);
    println!(
        "Use --json for supporting measurements, settings, deltas and bounded recent history. Use --deep for bounded duplicate and NATS detail."
    );
}
