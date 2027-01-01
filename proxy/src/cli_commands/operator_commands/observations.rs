//! A single authenticated stats response binds aggregates to their NSM owner.

use super::*;

const SCOPE: &str = "current_runtime_aggregate";

pub(super) async fn run(args: &[String]) -> Result<(), Error> {
    // These aggregates have no agent, request, connection or retained-file filter.
    let mut instance = None;
    let mut runtime = None;
    let mut details = false;
    let mut json_output = safeyolo_proxy::operator_output::json_requested();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => json_output = true,
            "--details" => details = true,
            "--instance" | "--runtime" => {
                let value = args.next().ok_or("namespace option requires an ID")?;
                if arg == "--instance" {
                    instance = Some(value.as_str());
                } else {
                    runtime = Some(value.as_str());
                }
            }
            _ => return Err(safeyolo_proxy::cli_spec::usage::OBSERVATIONS.into()),
        }
    }
    let config_path = host_platform::config_path();
    let config = native_config::read(&config_path)
        .map_err(|_| "observation configuration unavailable or invalid")?;
    let selected = safeyolo_proxy::command_centre::Host::from_config(&config)?
        .ok_or("selected installation identity unavailable")?
        .instance_id()
        .map_err(|_| "selected installation identity unavailable or invalid")?;
    let stats = native_client::admin(
        &config_path,
        "/stats",
        Method::GET,
        Value::Null,
        Duration::from_secs(5),
    )
    .await
    // Do not echo arbitrary API error bodies, configuration values or tokens.
    .map_err(|_| "observation report unavailable; check the selected instance's Admin API and operator token")?;
    let mut report = report(&stats, &selected, instance, runtime)?;
    report["source"]["config"] = json!(config_path);
    if json_output {
        println!("{}", context_json(&report)?);
        Ok(())
    } else {
        show(&report, details)
    }
}

fn report(
    stats: &Value,
    selected: &str,
    instance: Option<&str>,
    runtime: Option<&str>,
) -> Result<Value, Error> {
    let source = &stats["observation_source"];
    let instance_id = source["instance_id"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or("observation instance identity unavailable")?;
    let runtime_id = source["runtime_id"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or("observation runtime identity unavailable")?;
    if instance_id != selected {
        return Err("observation instance does not match the selected installation; check its config and readiness".into());
    }
    if instance.is_some_and(|expected| expected != instance_id) {
        return Err("current observation instance does not match --instance; historical aggregates are unavailable".into());
    }
    if runtime.is_some_and(|expected| expected != runtime_id) {
        return Err("current observation runtime does not match --runtime; a restart changes the namespace and historical aggregates are unavailable".into());
    }
    if !source["queue_limits"].is_object()
        || !source["payload_layers"].is_array()
        || !source["capture"]["state"].is_string()
        || !source["wire_source_active"].is_boolean()
    {
        return Err("observation availability data unavailable or incomplete".into());
    }
    let observations = &stats["observations"];
    if observations["layers"]
        .as_object()
        .is_none_or(|v| v.is_empty())
        || observations["sinks"]
            .as_object()
            .is_none_or(|v| v.is_empty())
        || !observations["wire_source"].is_object()
        || !observations["behaviour"]["series"].is_array()
        || observations["behaviour"]["series"]
            .as_array()
            .is_some_and(|series| series.iter().any(|row| !row.is_object()))
        || !observations["behaviour"]["observation_loss_total"].is_object()
        || !observations["observation_gap_ranges_total"].is_u64()
        || !observations["observation_sequence_exhausted_total"].is_u64()
    {
        return Err(
            "observation measurements unavailable or incomplete; no zero report was substituted"
                .into(),
        );
    }
    Ok(
        json!({"scope":SCOPE,"source":source,"observations":observations,"request_count":stats["memory-monitor"]["total_flows"],"connection_count":stats["memory-monitor"]["active_connections"]}),
    )
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn format_number(value: &Value) -> String {
    if let Some(n) = value.as_u64() {
        n.to_string()
    } else if let Some(n) = value.as_i64() {
        n.to_string()
    } else if let Some(f) = value.as_f64() {
        if (f - f.round()).abs() < 1e-9 && f.abs() < 1e15 {
            format!("{}", f.round() as i64)
        } else {
            format!("{f:.4}")
        }
    } else {
        safeyolo_proxy::operator_output::text(value)
    }
}

fn format_queue_limits(limits: &Value) -> String {
    let Some(obj) = limits.as_object() else {
        return safeyolo_proxy::operator_output::text(limits);
    };
    let mut parts = Vec::new();
    if let Some(items) = obj.get("items").and_then(Value::as_u64) {
        parts.push(format!("{items} items"));
    }
    if let Some(bytes) = obj.get("bytes").and_then(Value::as_u64) {
        parts.push(format_bytes(bytes));
    }
    for (k, v) in obj {
        if !matches!(k.as_str(), "items" | "bytes") {
            parts.push(format!(
                "{}: {}",
                safe(&k.replace('_', " ")),
                format_number(v)
            ));
        }
    }
    if parts.is_empty() {
        "none".into()
    } else {
        parts.join(", ")
    }
}

fn format_capture_summary(capture: &Value) -> Vec<String> {
    let mut lines = Vec::new();
    let state = capture["state"]
        .as_str()
        .map(|s| safe(&s.replace('_', " ")))
        .unwrap_or_else(|| "unknown".into());
    lines.push(format!("Capture: {state}"));
    if let Some(outputs) = capture["outputs"].as_object() {
        for (name, status) in outputs {
            let configured = status["configured"].as_bool();
            let subscribed = status["subscribed"].as_bool();
            let desc = match (configured, subscribed) {
                (Some(true), Some(true)) => "configured, subscribed".to_owned(),
                (Some(true), Some(false)) => "configured, not subscribed".to_owned(),
                (Some(false), _) => "disabled".to_owned(),
                _ => safeyolo_proxy::operator_output::text(status),
            };
            lines.push(format!("  Capture output {}: {desc}", safe(name)));
        }
    }
    lines
}

fn render_details_with_width(report: &Value, columns: usize) -> Result<String, Error> {
    use safeyolo_proxy::operator_output::render_table;
    use std::fmt::Write;
    let source = &report["source"];
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}",
        safeyolo_proxy::cli_spec::template(
            "observations",
            "namespace",
            &[
                (
                    "instance",
                    &safeyolo_proxy::operator_output::text(&source["instance_id"])
                ),
                (
                    "runtime",
                    &safeyolo_proxy::operator_output::text(&source["runtime_id"])
                )
            ]
        )
    );
    let _ = writeln!(
        out,
        "Queue limits: {}",
        format_queue_limits(&source["queue_limits"])
    );
    let payload_layers: Vec<String> = source["payload_layers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(safe)
        .collect();
    let _ = writeln!(
        out,
        "Payload capture layers: {}",
        if payload_layers.is_empty() {
            "none".into()
        } else {
            payload_layers.join(", ")
        }
    );
    for line in format_capture_summary(&source["capture"]) {
        let _ = writeln!(out, "{line}");
    }
    let wire_active = if source["wire_source_active"] == true {
        "active"
    } else {
        "inactive"
    };
    let _ = writeln!(out, "Wire source: {wire_active}");

    let observations = &report["observations"];
    let _ = writeln!(out, "\nCanonical admission");
    let mut layer_rows = Vec::new();
    if let Some(layers) = observations["layers"].as_object() {
        for (layer, values) in layers {
            let num = |key: &str| {
                values
                    .get(key)
                    .and_then(Value::as_u64)
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "-".into())
            };
            let bytes = |key: &str| {
                values
                    .get(key)
                    .and_then(Value::as_u64)
                    .map(format_bytes)
                    .unwrap_or_else(|| "-".into())
            };
            layer_rows.push(vec![
                safe(layer),
                num("observations_total"),
                num("observation_bus_dropped_total"),
                bytes("observation_metadata_bytes_total"),
                bytes("observation_payload_bytes_total"),
            ]);
        }
    }
    if !layer_rows.is_empty() {
        out.push_str(&render_table(
            &["LAYER", "OBSERVATIONS", "DROPPED", "METADATA", "PAYLOAD"],
            &layer_rows,
            columns,
        ));
    }
    let _ = writeln!(
        out,
        "Gap ranges: {}  |  Sequence exhausted: {}",
        format_number(&observations["observation_gap_ranges_total"]),
        format_number(&observations["observation_sequence_exhausted_total"]),
    );

    let _ = writeln!(out, "\nSink capture");
    let mut sink_rows = Vec::new();
    if let Some(sinks) = observations["sinks"].as_object() {
        for (sink, values) in sinks {
            let num = |key: &str| {
                values
                    .get(key)
                    .and_then(Value::as_u64)
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "-".into())
            };
            let sink_bytes = values.get("sink_bytes_total").and_then(Value::as_u64);
            let consumer_bytes = values
                .get("observation_consumer_metadata_bytes_total")
                .and_then(Value::as_u64);
            let bytes = match (sink_bytes, consumer_bytes) {
                (Some(0), Some(meta)) | (None, Some(meta)) => {
                    format!("{} (meta)", format_bytes(meta))
                }
                (Some(b), _) => format_bytes(b),
                (None, None) => "-".into(),
            };
            sink_rows.push(vec![
                safe(sink),
                bytes,
                num("sink_dropped_observations_total"),
                num("sink_errors_total"),
                num("sink_disconnects_total"),
            ]);
        }
    }
    if !sink_rows.is_empty() {
        out.push_str(&render_table(
            &["SINK", "BYTES", "DROPPED", "ERRORS", "DISCONNECTS"],
            &sink_rows,
            columns,
        ));
    }

    if let Some(wire) = observations["wire_source"].as_object()
        && !wire.is_empty()
    {
        let _ = writeln!(out, "\nWire source counters");
        let wire_rows: Vec<Vec<String>> = wire
            .iter()
            .map(|(k, v)| vec![safe(&k.replace('_', " ")), format_number(v)])
            .collect();
        out.push_str(&render_table(&["METRIC", "VALUE"], &wire_rows, columns));
    }

    let _ = writeln!(out, "\nTransport behaviour");
    if let Some(losses) = observations["behaviour"]["observation_loss_total"].as_object() {
        let non_zero: Vec<String> = losses
            .iter()
            .filter_map(|(reason, count)| {
                let n = count.as_u64()?;
                (n > 0).then(|| format!("{}={n}", safe(reason)))
            })
            .collect();
        let _ = writeln!(
            out,
            "  Loss by reason: {}",
            if non_zero.is_empty() {
                "none".into()
            } else {
                non_zero.join(", ")
            }
        );
    }
    let inner_columns = columns.saturating_sub(4).max(40);
    for series in observations["behaviour"]["series"]
        .as_array()
        .ok_or("behaviour series unavailable")?
    {
        let _ = writeln!(
            out,
            "\n  Series: {} · {} · {} · {}",
            safe(text(&series["point"])),
            safe(text(&series["layer"])),
            safe(text(&series["transport"])),
            safe(text(&series["direction"])),
        );
        let mut metric_rows = Vec::new();
        for (name, value) in series.as_object().ok_or("behaviour series unavailable")? {
            if matches!(name.as_str(), "point" | "layer" | "transport" | "direction") {
                continue;
            }
            if value.is_object() {
                let count = format_number(&value["count"]);
                let sum = format_number(&value["sum"]);
                let buckets = value["buckets"]
                    .as_array()
                    .ok_or("behaviour histogram buckets unavailable")?
                    .iter()
                    .map(|bucket| format!("<={}:{}", bucket["le"], bucket["count"]))
                    .collect::<Vec<_>>()
                    .join(", ");
                metric_rows.push(vec![
                    safe(name),
                    format!("count={count}, sum={sum}"),
                    safe(&buckets),
                ]);
            } else {
                metric_rows.push(vec![safe(name), format_number(value), String::new()]);
            }
        }
        if !metric_rows.is_empty() {
            for line in render_table(
                &["METRIC", "VALUE", "CUMULATIVE BUCKETS"],
                &metric_rows,
                inner_columns,
            )
            .lines()
            {
                let _ = writeln!(out, "    {line}");
            }
        }
    }
    Ok(out)
}

fn show(report: &Value, details: bool) -> Result<(), Error> {
    if !details {
        println!(
            "{}",
            safeyolo_proxy::cli_spec::template(
                "observations",
                "summary",
                &[
                    (
                        "requests",
                        &safeyolo_proxy::operator_output::text(&report["request_count"])
                    ),
                    (
                        "connections",
                        &safeyolo_proxy::operator_output::text(&report["connection_count"])
                    ),
                    (
                        "loss",
                        &if let Some(count) =
                            report["observations"]["observation_gap_ranges_total"].as_u64()
                        {
                            safeyolo_proxy::cli_spec::template(
                                "observations",
                                "observed",
                                &[("value", &count.to_string())],
                            )
                        } else {
                            "unavailable".into()
                        }
                    )
                ]
            )
        );
        return Ok(());
    }
    print!(
        "{}",
        render_details_with_width(report, safeyolo_proxy::operator_output::terminal_columns())?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observations_details_renders_tables_and_consumer_metadata_within_80_cols() {
        let sample = json!({
            "scope": SCOPE,
            "request_count": 4,
            "connection_count": 1,
            "source": {
                "instance_id": "sy-0123456789abcdef0123456789abcdef",
                "runtime_id": "rt-1",
                "queue_limits": {"items": 1024, "bytes": 16_777_216},
                "payload_layers": [],
                "capture": {
                    "state": "not_running",
                    "outputs": {
                        "file": {"configured": true, "subscribed": false}
                    }
                },
                "wire_source_active": false
            },
            "observations": {
                "layers": {
                    "transport_stream": {
                        "observations_total": 10,
                        "observation_bus_dropped_total": 2,
                        "observation_metadata_bytes_total": 2048,
                        "observation_payload_bytes_total": 0
                    }
                },
                "sinks": {
                    "metrics": {
                        "sink_bytes_total": 0,
                        "observation_consumer_metadata_bytes_total": 4096,
                        "sink_dropped_observations_total": 0,
                        "sink_errors_total": 0,
                        "sink_disconnects_total": 0
                    },
                    "file": {
                        "sink_bytes_total": 0,
                        "sink_dropped_observations_total": 0,
                        "sink_errors_total": 3,
                        "sink_disconnects_total": 0
                    }
                },
                "wire_source": {
                    "wire_packets_received_total": 0
                },
                "behaviour": {
                    "observation_loss_total": {"queue_full": 2, "disabled": 0},
                    "series": [{
                        "point": "agent_uds",
                        "layer": "application",
                        "transport": "http",
                        "direction": "request",
                        "observation_chunk_bytes": {
                            "count": 2,
                            "sum": 512,
                            "buckets": [{"le": 1024, "count": 2}]
                        }
                    }]
                },
                "observation_gap_ranges_total": 1,
                "observation_sequence_exhausted_total": 0
            }
        });
        let rendered = render_details_with_width(&sample, 80).unwrap();
        assert!(
            rendered.contains("Queue limits: 1024 items, 16.0 MiB"),
            "{rendered}"
        );
        assert!(
            rendered.contains("Payload capture layers: none"),
            "{rendered}"
        );
        assert!(rendered.contains("Capture: not running"), "{rendered}");
        assert!(
            rendered.contains("Capture output file: configured, not subscribed"),
            "{rendered}"
        );
        assert!(rendered.contains("4.0 KiB (meta)"), "{rendered}");
        assert!(
            rendered.contains("Loss by reason: queue_full=2"),
            "{rendered}"
        );
        assert!(!rendered.contains('{'), "{rendered}");
        assert!(!rendered.contains('['), "{rendered}");
    }
}
