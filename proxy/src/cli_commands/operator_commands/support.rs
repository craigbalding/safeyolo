//! Human verification and original-receipt recovery using the existing owners.
use super::*;
use safeyolo_proxy::coord_tools::Client;

pub(super) fn handles(options: &Options) -> bool {
    options.positional.first().is_some_and(|command| {
        matches!(
            command.as_str(),
            "verify" | "notices" | "result" | "receipts" | "receipt" | "recover"
        )
    })
}

fn client(root: &Path, options: &Options) -> Result<Client, Error> {
    let name = options
        .agent
        .as_deref()
        .ok_or("select the initiating support agent with --agent NAME")?;
    selected_agent(root, name)?;
    let config = native_config::read(&host_platform::config_path())?;
    let socket = config.listeners.iter().find(|listener| listener.agent_id == name)
        .ok_or("selected support agent has no configured listener; on this source, inspect its agent status and proxy configuration")?;
    Ok(Client {
        socket: Some(socket.socket_path.clone()),
        token_file: config.data_dir().join("agent_token"),
        home: options.home.clone(),
    })
}

fn unavailable(error: &Error, next: &str) -> Value {
    json!({"availability":"unavailable","reason":safe(&error.to_string()),"next_action":next})
}

async fn verify(
    root: &Path,
    options: &Options,
    grant_name: &str,
    target: &str,
) -> Result<Value, Error> {
    let client = client(root, options)?;
    let arguments: Vec<_> = std::iter::once("check".to_owned())
        .chain(options.home.iter().cloned())
        .collect();
    let connection = safeyolo_proxy::coord_rooms::federation::run(root, &arguments).await;
    let mut view = json!({"source_root":root,"support":selected_agent(root, options.agent.as_deref().unwrap())?,"home":options.home,
        "verified":false,"checked_at":time::OffsetDateTime::now_utc().unix_timestamp(),"target":target,"grant":grant_name,
        "model_health":"unverified","connection":match connection {Ok(value)=>value,Err(error)=>unavailable(&error,"On the selected source, inspect configure connection → verify; restore the named owner and route.")}});
    let grants = match client.get("/support/grants").await {
        Ok(grants) => grants,
        Err(error) => {
            view["authority"] = unavailable(
                &error,
                "Inspect the selected owner's current grant, the source support run and its protected route.",
            );
            return Ok(view);
        }
    };
    view["owner_instance_id"] = grants["instance_id"].clone();
    let selected = grants["grants"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|grant| grant["name"] == grant_name);
    let Some(grant) = selected else {
        view["authority"] = json!({"availability":"not_granted","next_action":"On the destination owner, configure support for this current durable support identity. Other grants do not establish this selected path."});
        return Ok(view);
    };
    view["authority"] = grant.clone();
    let target = grant["target_status"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|row| row["name"] == target || row["agent_id"] == target);
    let Some(target) = target.filter(|target| target["active"] == true) else {
        view["next_action"] = json!(
            "On the destination owner, inspect the grant's expiry, peer trust generation and durable target bindings; use configure support to review a deliberate change."
        );
        return Ok(view);
    };
    let id = format!("inspect-{}", uuid::Uuid::new_v4().simple());
    // Print the chosen identity before any submission, including a lost reply.
    eprintln!(
        "Inspection operation ID: {}. If the reply is lost, read support result with this original ID and the same source agent/home.",
        safe(&id)
    );
    view["operation_id"] = json!(id);
    match client
        .call(
            "support_operation",
            &json!({"purpose":"Inspect target support state","operation_id":id,"grant":grant_name,"instance_id":grants["instance_id"],
        "target_id":target["agent_id"],"expected_run":null,"operation":{"action":"inspect"}}),
        )
        .await
    {
        Ok(receipt) => {
            view["verified"] = json!(
                receipt["completion_verified"] == true
                    && receipt["instance_id"] == grants["instance_id"]
            );
            view["inspection"] = receipt["result"].clone();
            view["receipt"] = safeyolo_coord_runtime::peer_support::operations::receipts::summary(&receipt);
        }
        Err(error) => {
            view["inspection"] = unavailable(
                &error,
                "Read the original support result on the same source agent/home. On the owner, support receipts and support recover remain the local recovery path. No automatic retry was made.",
            )
        }
    }
    Ok(view)
}

async fn notices(root: &Path, options: &Options) -> Result<Value, Error> {
    let client = client(root, options)?;
    let grants = client.get("/support/grants").await?;
    let owner = grants["instance_id"]
        .as_str()
        .ok_or("notice owner identity unavailable")?;
    let page = client
        .get(&format!(
            "/api/coord/attention/wait?since={}&limit={}&timeout=0&instance_id={}",
            options.since,
            options.lines,
            encoded(owner)
        ))
        .await?;
    if page["instance_id"] != owner {
        return Err("notice feed belongs to another owner; preserve the original cursor".into());
    }
    let mut notices = Vec::new();
    for edge in page["edges"].as_array().ok_or("notice feed unavailable")? {
        if edge["kind"] != "operational_event" {
            continue;
        }
        let id = edge["attention_id"]
            .as_str()
            .filter(|id| safeyolo_proxy::coord_tools::attention_id(id))
            .ok_or("invalid notice identity")?;
        let resolved = client
            .get(&format!(
                "/api/coord/attention/{id}/object?instance_id={}",
                encoded(owner)
            ))
            .await;
        notices.push(match resolved {
            Ok(value) if value["edge"] == *edge => value,
            Ok(_) => json!({"edge":edge,"availability":"unavailable","next_action":"Read this original attention identity on its owner; the returned binding differed."}),
            Err(error) => json!({"edge":edge,"availability":"unavailable","reason":safe(&error.to_string()),"next_action":"Inspect the current notice selection and durable identity on this owner. Missing evidence is not a healthy empty result."}),
        });
    }
    Ok(
        json!({"instance_id":owner,"home":options.home,"notices":notices,"scanned_cursor":page["next_cursor"],"availability":"read",
        "limits":"This is one retained feed page, not all history or model health. The notice cursor is separate from coding-harness cursors. No task, approval or signal was completed."}),
    )
}

pub(super) async fn run(root: &Path, options: &Options) -> Result<(), Error> {
    let parts: Vec<_> = options.positional.iter().map(String::as_str).collect();
    let value = match parts.as_slice() {
        ["verify", grant, target] => verify(root, options, grant, target).await?,
        ["notices"] => notices(root, options).await?,
        ["result", id] => {
            let receipt = client(root, options)?.call("read_support_operation", &json!({"operation_id":id})).await?;
            let mut value = json!({"receipt":safeyolo_coord_runtime::peer_support::operations::receipts::summary(&receipt),"output_included":options.output});
            if options.output { value["recorded_result"] = receipt["result"].clone(); }
            value
        }
        ["receipts"] => admin(root, "/admin/support-operations/list", Method::POST, json!({"limit":options.lines,"target_id":options.agent.as_deref().map(|name| selected_agent(root,name)).transpose()?.map(|agent| agent["agent_id"].clone())})).await?,
        [command @ ("receipt" | "recover"), id] => admin(root, "/admin/support-operations/read", Method::POST,
            json!({"operation_id":id,"initiator":options.initiator,"include_output":options.output,"current":*command=="recover"})).await?,
        _ => return Err(safeyolo_proxy::cli_spec::usage::SUPPORT.into()),
    };
    if options.json {
        print_json(&value)?;
    } else {
        show(&value)?;
    }
    if parts.first() == Some(&"verify") && value["verified"] != true {
        return Err("selected support inspection was not verified; follow the reported owner-specific next action".into());
    }
    Ok(())
}

fn format_unix_seconds(value: &Value) -> Option<String> {
    let seconds = value
        .as_i64()
        .or_else(|| value.as_u64().and_then(|v| i64::try_from(v).ok()))
        .or_else(|| value.as_f64().map(|v| v as i64))?;
    let dt = time::OffsetDateTime::from_unix_timestamp(seconds).ok()?;
    Some(format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
    ))
}

fn format_unix_millis(value: &Value) -> Option<String> {
    let millis = value
        .as_i64()
        .or_else(|| value.as_u64().and_then(|v| i64::try_from(v).ok()))?;
    let seconds = millis.div_euclid(1_000);
    format_unix_seconds(&json!(seconds))
}

fn format_age_ms(value: &Value) -> Option<String> {
    let ms = value.as_u64()?;
    if ms < 1_000 {
        Some(format!("{ms}ms"))
    } else if ms < 60_000 {
        Some(format!("{:.1}s", ms as f64 / 1_000.0))
    } else if ms < 3_600_000 {
        let mins = ms / 60_000;
        let secs = (ms % 60_000) / 1_000;
        if secs == 0 {
            Some(format!("{mins}m"))
        } else {
            Some(format!("{mins}m {secs}s"))
        }
    } else {
        let hours = ms / 3_600_000;
        let mins = (ms % 3_600_000) / 60_000;
        if mins == 0 {
            Some(format!("{hours}h"))
        } else {
            Some(format!("{hours}h {mins}m"))
        }
    }
}

fn format_scalar(value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::Bool(b) => Some(if *b { "yes" } else { "no" }.into()),
        Value::String(s) if s.is_empty() => None,
        Value::String(s) => Some(safe(s)),
        Value::Number(n) => Some(n.to_string()),
        Value::Array(items) if items.is_empty() => None,
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().filter_map(format_scalar).collect();
            if parts.is_empty() {
                None
            } else {
                Some(parts.join(", "))
            }
        }
        Value::Object(_) => None,
    }
}

fn push_field(out: &mut String, indent: &str, label: &str, value: &Value) {
    if let Some(rendered) = format_scalar(value) {
        use std::fmt::Write;
        let _ = writeln!(out, "{indent}{label}: {rendered}");
    }
}

fn push_timestamp_secs(out: &mut String, indent: &str, label: &str, value: &Value) {
    if let Some(ts) = format_unix_seconds(value) {
        use std::fmt::Write;
        let _ = writeln!(out, "{indent}{label}: {ts}");
    } else if let Some(s) = value.as_str().filter(|s| !s.is_empty()) {
        use std::fmt::Write;
        let _ = writeln!(out, "{indent}{label}: {}", safe(s));
    }
}

pub(super) fn format_binding_rows(value: &Value, name_key: &str) -> Vec<Vec<String>> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .map(|row| {
            let name = row[name_key]
                .as_str()
                .or_else(|| row["name"].as_str())
                .or_else(|| row["factory"].as_str())
                .or_else(|| row["agent_id"].as_str())
                .unwrap_or("unknown");
            let status = if row["active"] == true {
                "active".to_owned()
            } else if let Some(s) = row["status"].as_str().filter(|s| !s.is_empty()) {
                safe(s)
            } else if row["active"] == false {
                "inactive".to_owned()
            } else {
                "unknown".to_owned()
            };
            let detail = row["reason"]
                .as_str()
                .or_else(|| row["detail"].as_str())
                .or_else(|| row["error"].as_str())
                .map(safe)
                .unwrap_or_default();
            vec![safe(name), status, detail]
        })
        .collect()
}

fn render_recorded_action(value: &Value) -> Option<String> {
    if let Some(s) = value.as_str().filter(|s| !s.is_empty()) {
        return Some(safe(s));
    }
    let obj = value.as_object()?;
    let mut parts = Vec::new();
    for (k, v) in obj {
        if let Some(s) = format_scalar(v) {
            parts.push(format!("{}={s}", safe(&k.replace('_', " "))));
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

fn render_receipt(out: &mut String, value: &Value) {
    use std::fmt::Write;
    let op_id = value["operation_id"]
        .as_str()
        .map(safe)
        .unwrap_or_else(|| "unknown".into());
    let state = value["state"]
        .as_str()
        .map(safe)
        .unwrap_or_else(|| "unknown".into());
    let _ = writeln!(out, "Support receipt {op_id} ({state})");

    let target_display = match (value["target_name"].as_str(), value["target_id"].as_str()) {
        (Some(name), _) if !name.is_empty() => Some(safe(name)),
        (_, Some(id)) if !id.is_empty() => Some(safe(id)),
        _ => None,
    };
    if let Some(target) = target_display {
        let _ = writeln!(out, "  Target: {target}");
    }
    push_field(out, "  ", "Action", &value["action"]);
    if let Some(sel) = render_recorded_action(&value["recorded_action"]) {
        let _ = writeln!(out, "  Action details: {sel}");
    }
    push_field(out, "  ", "Lifecycle", &value["lifecycle_operation"]);
    push_field(out, "  ", "Initiator", &value["initiator"]);
    push_field(out, "  ", "Owning instance", &value["instance_id"]);
    if let Some(grant) = value["grant"].as_str().filter(|s| !s.is_empty()) {
        let expiry = value["grant_expires_at"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|e| format!("expires {}", safe(e)))
            .unwrap_or_else(|| "standing".into());
        let _ = writeln!(out, "  Grant: {} ({expiry})", safe(grant));
    }
    push_timestamp_secs(out, "  ", "Requested", &value["requested_at"]);
    push_timestamp_secs(out, "  ", "Finished", &value["finished_at"]);
    push_field(out, "  ", "Execution started", &value["execution_started"]);
    push_field(
        out,
        "  ",
        "Completion verified",
        &value["completion_verified"],
    );
    push_field(out, "  ", "Target run", &value["target_run"]);
    push_field(out, "  ", "Resulting run", &value["resulting_run"]);
    if let Some(purpose) = value["agent_stated_purpose"]
        .as_str()
        .filter(|s| !s.is_empty())
    {
        let _ = writeln!(out, "  Agent-stated purpose (untrusted):");
        for line in safe(purpose).lines() {
            let _ = writeln!(out, "    | {line}");
        }
    }
    if value["audit_event_id"].is_null() {
        let _ = writeln!(out, "  Audit: pending or unavailable");
    } else {
        push_field(out, "  ", "Audit event", &value["audit_event_id"]);
        push_field(out, "  ", "Audit status", &value["audit_status"]);
    }
    push_field(out, "  ", "Diagnostic", &value["diagnostic"]);
    push_field(out, "  ", "Recovery", &value["recovery"]);
}

fn render_inspection(out: &mut String, value: &Value) {
    use std::fmt::Write;
    push_field(out, "  ", "Availability", &value["availability"]);
    push_field(out, "  ", "Reason", &value["reason"]);
    push_field(out, "  ", "Sandbox", &value["runtime_state"]);
    push_field(out, "  ", "Control", &value["control_state"]);
    push_field(out, "  ", "Guest execution", &value["exec"]);
    push_field(out, "  ", "Harness", &value["agent_state"]);
    push_field(out, "  ", "Proxy attachment", &value["proxy_attachment"]);
    push_field(out, "  ", "Sandbox run", &value["run_id"]);
    push_field(out, "  ", "Launch", &value["launch_id"]);
    push_field(out, "  ", "Next action", &value["next_action"]);

    let observations = &value["observations"];
    if observations.is_object() {
        push_field(
            out,
            "  ",
            "Observation coverage",
            &observations["availability"],
        );
        if let Some(sources) = observations["sources"].as_array()
            && !sources.is_empty()
        {
            let rows: Vec<Vec<String>> = sources
                .iter()
                .map(|source| {
                    let name = source["source"]
                        .as_str()
                        .map(safe)
                        .unwrap_or_else(|| "unknown".into());
                    let observed = format_unix_millis(&source["last_observed_at"])
                        .unwrap_or_else(|| "-".into());
                    let age = format_age_ms(&source["age_ms"]).unwrap_or_else(|| "-".into());
                    let status = source["unavailable_reason"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .map(|r| format!("unavailable: {}", safe(r)))
                        .unwrap_or_else(|| "ok".into());
                    vec![name, observed, age, status]
                })
                .collect();
            let _ = writeln!(out);
            out.push_str(&format_table(
                &["SOURCE", "LAST OBSERVED", "AGE", "STATUS"],
                &rows,
            ));
        }
        push_field(out, "  ", "Next action", &observations["next_action"]);
    }
}

fn render_connection(out: &mut String, value: &Value) {
    use std::fmt::Write;
    let _ = writeln!(out, "Connection");
    push_field(out, "  ", "Configured", &value["configured"]);
    push_field(out, "  ", "Active", &value["configuration_active"]);
    if let Some(protection) = value["protection"].as_object() {
        let state = if protection["verified"] == true {
            "verified"
        } else {
            "unavailable"
        };
        let _ = writeln!(out, "  Protection: {state}");
    } else {
        push_field(out, "  ", "Protection", &value["protection"]);
    }
    push_field(
        out,
        "  ",
        "Broker authentication",
        &value["broker_authentication"],
    );
    if let Some(owner) = value["owner"].as_object() {
        let state = if owner["identity_verified"] == true {
            "verified"
        } else {
            "unavailable"
        };
        let _ = writeln!(out, "  Owner identity: {state}");
    } else {
        push_field(out, "  ", "Owner", &value["owner"]);
    }
    push_field(out, "  ", "Availability", &value["availability"]);
    push_field(out, "  ", "Reason", &value["reason"]);
    push_field(out, "  ", "Next action", &value["recovery"]);
    push_field(out, "  ", "Next action", &value["next_action"]);
}

fn render_grant_status(out: &mut String, value: &Value) -> Result<(), Error> {
    use std::fmt::Write;
    let _ = writeln!(out, "Authority");
    push_field(out, "  ", "Status", &value["status"]);
    push_field(out, "  ", "Availability", &value["availability"]);
    push_field(out, "  ", "Active", &value["active"]);
    push_field(out, "  ", "Reason", &value["reason"]);
    if value["grant"].is_object() {
        out.push_str(&configure::format_record(&value["grant"], false, "  ")?);
    }
    let targets = format_binding_rows(&value["target_status"], "name");
    if !targets.is_empty() {
        let _ = writeln!(out, "  Target bindings:");
        for line in format_table(&["TARGET", "STATUS", "DETAIL"], &targets).lines() {
            let _ = writeln!(out, "    {line}");
        }
    }
    let factories = format_binding_rows(&value["factory_status"], "factory");
    if !factories.is_empty() {
        let _ = writeln!(out, "  Factory bindings:");
        for line in format_table(&["FACTORY", "STATUS", "DETAIL"], &factories).lines() {
            let _ = writeln!(out, "    {line}");
        }
    }
    push_field(
        out,
        "  ",
        "Matches recorded grant revision",
        &value["matches_recorded_revision"],
    );
    push_field(
        out,
        "  ",
        "Matches recorded initiator",
        &value["matches_recorded_initiator"],
    );
    push_field(out, "  ", "Next action", &value["next_action"]);
    Ok(())
}

pub(super) fn render_human(value: &Value) -> Result<String, Error> {
    use std::fmt::Write;
    let mut out = String::new();
    if let Some(rows) = value["receipts"].as_array() {
        if rows.is_empty() {
            let total = value["total"].as_u64().unwrap_or(0);
            let _ = writeln!(
                out,
                "No support receipts match this selection ({total} total)."
            );
        } else {
            let table_rows: Vec<Vec<String>> = rows
                .iter()
                .map(|row| {
                    let op = row["operation_id"]
                        .as_str()
                        .map(safe)
                        .unwrap_or_else(|| "-".into());
                    let action = row["action"]
                        .as_str()
                        .map(safe)
                        .unwrap_or_else(|| "-".into());
                    let target = row["target_name"]
                        .as_str()
                        .or_else(|| row["target_id"].as_str())
                        .map(safe)
                        .unwrap_or_else(|| "-".into());
                    let state = row["state"]
                        .as_str()
                        .map(safe)
                        .unwrap_or_else(|| "-".into());
                    let requested =
                        format_unix_seconds(&row["requested_at"]).unwrap_or_else(|| "-".into());
                    let grant = row["grant"]
                        .as_str()
                        .map(safe)
                        .unwrap_or_else(|| "-".into());
                    vec![op, action, target, state, requested, grant]
                })
                .collect();
            out.push_str(&format_table(
                &[
                    "OPERATION",
                    "ACTION",
                    "TARGET",
                    "OUTCOME",
                    "REQUESTED",
                    "GRANT",
                ],
                &table_rows,
            ));
        }
        if let Some(omitted) = value["omitted"].as_u64().filter(|&n| n > 0) {
            let _ = writeln!(
                out,
                "\n{omitted} older receipt(s) omitted (increase --lines to show more)."
            );
        }
        let _ = writeln!(
            out,
            "\nInspect one: safeyolo support receipt OPERATION_ID (or support recover OPERATION_ID)."
        );
        return Ok(out);
    }

    if let Some(rows) = value["notices"].as_array() {
        if rows.is_empty() {
            let _ = writeln!(out, "No operational notices in this page.");
        } else {
            let table_rows: Vec<Vec<String>> = rows
                .iter()
                .map(|row| {
                    let object = &row["object"];
                    let reference = &object["reference"];
                    let kind = reference["kind"].as_str().map(safe).unwrap_or_else(|| {
                        row["availability"]
                            .as_str()
                            .map(safe)
                            .unwrap_or_else(|| "unavailable".into())
                    });
                    let target = reference["target"]
                        .as_str()
                        .map(safe)
                        .unwrap_or_else(|| "-".into());
                    let when = format_unix_seconds(&reference["source_time"])
                        .or_else(|| format_unix_seconds(&reference["observed_at"]))
                        .unwrap_or_else(|| "-".into());
                    let detail = object["message"]
                        .as_str()
                        .or_else(|| row["reason"].as_str())
                        .or_else(|| reference["state"].as_str())
                        .map(safe)
                        .unwrap_or_else(|| "-".into());
                    vec![when, kind, target, detail]
                })
                .collect();
            out.push_str(&format_table(
                &["TIME", "NOTICE", "TARGET", "SUMMARY"],
                &table_rows,
            ));
            for row in rows {
                if let Some(next) = row["next_action"].as_str().filter(|s| !s.is_empty()) {
                    let _ = writeln!(out, "  Next action: {}", safe(next));
                }
            }
        }
        if let Some(cursor) = format_scalar(&value["scanned_cursor"]) {
            let _ = writeln!(out, "\nNext page: --since {cursor}");
        }
        return Ok(out);
    }

    // Single-object views: verify, receipt, recover, result.
    if value.get("verified").is_some() {
        let verified = value["verified"] == true;
        let grant_name = value["grant"].as_str().map(safe).unwrap_or_default();
        let target = value["target"].as_str().map(safe).unwrap_or_default();
        let status = if verified { "verified" } else { "not verified" };
        let _ = writeln!(out, "Support verify: {grant_name} -> {target} ({status})");
        if let Some(support_name) = value["support"]["name"].as_str() {
            let _ = writeln!(out, "  Support agent: {}", safe(support_name));
        }
        push_field(&mut out, "  ", "Home route", &value["home"]);
        push_field(
            &mut out,
            "  ",
            "Owning instance",
            &value["owner_instance_id"],
        );
        push_field(&mut out, "  ", "Next action", &value["next_action"]);
        push_field(&mut out, "  ", "Recovery", &value["recovery"]);
    } else {
        push_field(&mut out, "", "Next action", &value["next_action"]);
        push_field(&mut out, "", "Recovery", &value["recovery"]);
    }

    if value["connection"].is_object() {
        if !out.is_empty() {
            let _ = writeln!(out);
        }
        render_connection(&mut out, &value["connection"]);
    }
    if value["authority"].is_object() {
        if !out.is_empty() {
            let _ = writeln!(out);
        }
        render_grant_status(&mut out, &value["authority"])?;
    }
    if value["inspection"].is_object() {
        if !out.is_empty() {
            let _ = writeln!(out);
        }
        let _ = writeln!(out, "Inspection");
        render_inspection(&mut out, &value["inspection"]);
    }
    if value["current_target"].is_object() {
        if !out.is_empty() {
            let _ = writeln!(out);
        }
        let _ = writeln!(out, "Current target");
        push_field(
            &mut out,
            "  ",
            "Availability",
            &value["current_target"]["availability"],
        );
        push_timestamp_secs(
            &mut out,
            "  ",
            "Observed",
            &value["current_target"]["observed_at"],
        );
        push_field(
            &mut out,
            "  ",
            "Next action",
            &value["current_target"]["next_action"],
        );
        if value["current_target"]["state"].is_object() {
            render_inspection(&mut out, &value["current_target"]["state"]);
        }
    }
    if value["current_grant"].is_object() {
        if !out.is_empty() {
            let _ = writeln!(out);
        }
        render_grant_status(&mut out, &value["current_grant"])?;
    }
    if value["receipt"].is_object() {
        if !out.is_empty() {
            let _ = writeln!(out);
        }
        render_receipt(&mut out, &value["receipt"]);
    }
    Ok(out)
}

pub(super) fn show(value: &Value) -> Result<(), Error> {
    print!("{}", render_human(value)?);
    if value["output_included"] == true {
        if let Some(action) = render_recorded_action(&value["recorded_action"]) {
            println!("\nRecorded action: {action}");
        }
        println!("\nRecorded result (guest content — untrusted):");
        safeyolo_proxy::operator_output::evidence(&value["recorded_result"], 2);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn support_receipts_render_human_table_without_unix_epochs_or_json() {
        let payload = json!({
            "instance_id": "sy-0123456789abcdef0123456789abcdef",
            "total": 1,
            "omitted": 0,
            "receipts": [{
                "operation_id": "op-123",
                "action": "inspect",
                "target_name": "dron",
                "state": "completed",
                "requested_at": 1_700_000_000,
                "grant": "incident"
            }]
        });
        let rendered = render_human(&payload).unwrap();
        assert!(rendered.contains("OPERATION"), "{rendered}");
        assert!(rendered.contains("op-123"), "{rendered}");
        assert!(rendered.contains("dron"), "{rendered}");
        assert!(rendered.contains("2023-11-14 22:13:20 UTC"), "{rendered}");
        assert!(!rendered.contains("Unix seconds"), "{rendered}");
        assert!(!rendered.contains("1700000000"), "{rendered}");
        assert!(!rendered.contains('{'), "{rendered}");
    }

    #[test]
    fn support_notices_omit_boilerplate_limits_and_format_timestamps() {
        let payload = json!({
            "instance_id": "sy-0123456789abcdef0123456789abcdef",
            "scanned_cursor": 42,
            "limits": "This is one retained feed page, not all history or model health. No task, approval or signal was completed.",
            "notices": [{
                "object": {
                    "message": "sandbox stopped unexpectedly",
                    "reference": {
                        "kind": "sandbox_availability",
                        "target": "dron",
                        "source_time": 1_700_000_000
                    }
                }
            }]
        });
        let rendered = render_human(&payload).unwrap();
        assert!(rendered.contains("2023-11-14 22:13:20 UTC"), "{rendered}");
        assert!(rendered.contains("sandbox_availability"), "{rendered}");
        assert!(rendered.contains("dron"), "{rendered}");
        assert!(rendered.contains("Next page: --since 42"), "{rendered}");
        assert!(!rendered.contains("model health"), "{rendered}");
        assert!(
            !rendered.contains("No task, approval or signal"),
            "{rendered}"
        );
    }

    #[test]
    fn support_verify_hides_model_health_and_formats_bindings_and_observation_ages() {
        let payload = json!({
            "grant": "incident",
            "target": "dron",
            "verified": true,
            "model_health": "unverified",
            "support": {"name": "codey", "agent_id": "ag-11111111111111111111111111111111"},
            "authority": {
                "status": "active",
                "active": true,
                "target_status": [{"name": "dron", "active": true}]
            },
            "inspection": {
                "availability": "available",
                "runtime_state": "running",
                "observations": {
                    "availability": "complete",
                    "sources": [{
                        "source": "sandbox",
                        "last_observed_at": 1_700_000_000_000i64,
                        "age_ms": 2500
                    }]
                }
            }
        });
        let rendered = render_human(&payload).unwrap();
        assert!(
            rendered.contains("Support verify: incident -> dron (verified)"),
            "{rendered}"
        );
        assert!(rendered.contains("TARGET"), "{rendered}");
        assert!(rendered.contains("2.5s"), "{rendered}");
        assert!(rendered.contains("2023-11-14 22:13:20 UTC"), "{rendered}");
        assert!(!rendered.contains("Model health"), "{rendered}");
        assert!(!rendered.contains("Unix milliseconds"), "{rendered}");
        assert!(!rendered.contains('['), "{rendered}");
        assert!(!rendered.contains('{'), "{rendered}");
    }
}
