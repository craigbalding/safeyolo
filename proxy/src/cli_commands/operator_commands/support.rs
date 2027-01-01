//! Human verification and original-receipt recovery using the existing owners.
use super::*;
use safeyolo_proxy::{
    coord_tools::Client,
    operator_output::{
        fence_untrusted, format_unix_millis, format_unix_seconds, render_table, terminal_columns,
    },
};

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
            view["receipt"] =
                safeyolo_coord_runtime::peer_support::operations::receipts::summary(&receipt);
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
            let receipt = client(root, options)?
                .call("read_support_operation", &json!({"operation_id":id}))
                .await?;
            let mut value = json!({"receipt":safeyolo_coord_runtime::peer_support::operations::receipts::summary(&receipt),"output_included":options.output});
            if options.output {
                value["recorded_result"] = receipt["result"].clone();
            }
            value
        }
        ["receipts"] => {
            admin(
                root,
                "/admin/support-operations/list",
                Method::POST,
                json!({"limit":options.lines,"target_id":options.agent.as_deref().map(|name| selected_agent(root,name)).transpose()?.map(|agent| agent["agent_id"].clone())}),
            )
            .await?
        }
        [command @ ("receipt" | "recover"), id] => {
            admin(
                root,
                "/admin/support-operations/read",
                Method::POST,
                json!({"operation_id":id,"initiator":options.initiator,"include_output":options.output,"current":*command=="recover"}),
            )
            .await?
        }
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

fn format_caller(receipt: &Value) -> Option<String> {
    let initiator = &receipt["initiator"];
    if let Some(s) = initiator.as_str().filter(|s| !s.is_empty()) {
        return Some(safe(s));
    }
    if let Some(obj) = initiator.as_object() {
        let name = obj
            .get("agent")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                obj.get("agent_id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            });
        let remote = obj
            .get("remote")
            .and_then(|r| r.get("source_instance_id").or_else(|| r.get("instance_id")))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        if let Some(n) = name {
            return Some(match remote {
                Some(inst) => format!("{}@{}", safe(n), safe(inst)),
                None => safe(n),
            });
        }
    }
    receipt["initiator_principal"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(safe)
}

fn format_notice_target(target: &Value) -> String {
    if let Some(s) = target.as_str().filter(|s| !s.is_empty()) {
        return safe(s);
    }
    target["name"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| target["agent_id"].as_str().filter(|s| !s.is_empty()))
        .map(safe)
        .unwrap_or_else(|| "-".into())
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
            let status = if let Some(binding) = row["binding"].as_str().filter(|s| !s.is_empty()) {
                safe(binding)
            } else if row["active"] == true {
                "active".to_owned()
            } else if let Some(s) = row["status"].as_str().filter(|s| !s.is_empty()) {
                safe(s)
            } else if row["active"] == false {
                "inactive".to_owned()
            } else {
                "unknown".to_owned()
            };
            let mut details = Vec::new();
            if let Some(types) = format_scalar(&row["types"]) {
                details.push(format!("types: {types}"));
            }
            if let Some(snap) = row["snapshot_id"].as_str().filter(|s| !s.is_empty()) {
                details.push(format!("snapshot {}", safe(snap)));
            }
            if let Some(reason) = row["reason"]
                .as_str()
                .or_else(|| row["detail"].as_str())
                .or_else(|| row["error"].as_str())
                .filter(|s| !s.is_empty() && *s != "current")
            {
                details.push(safe(reason));
            }
            vec![safe(name), status, details.join("; ")]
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

fn render_receipt(out: &mut String, value: &Value, columns: usize) {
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
    if let Some(caller) = format_caller(value) {
        let _ = writeln!(out, "  Initiator: {caller}");
    }
    push_field(
        out,
        "  ",
        "Initiator principal (for --initiator)",
        &value["initiator_principal"],
    );
    push_field(out, "  ", "Owning instance", &value["instance_id"]);
    if let Some(grant) = value["grant"].as_str().filter(|s| !s.is_empty()) {
        let expiry = value["grant_expires_at"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|e| format!("expires {}", safe(e)))
            .unwrap_or_else(|| "standing".into());
        let rev = value["grant_revision"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|r| format!(", revision {}", safe(r)))
            .unwrap_or_default();
        let _ = writeln!(out, "  Grant: {} ({expiry}{rev})", safe(grant));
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
    push_field(
        out,
        "  ",
        "Last recorded state",
        &value["last_recorded_state"],
    );
    push_field(out, "  ", "Target run", &value["target_run"]);
    push_field(out, "  ", "Resulting run", &value["resulting_run"]);
    if let Some(purpose) = value["agent_stated_purpose"]
        .as_str()
        .filter(|s| !s.is_empty())
    {
        render_agent_stated_purpose(out, None, purpose, columns);
    }
    if value["audit_event_id"].is_null() {
        let _ = writeln!(out, "  Audit: pending or unavailable");
    } else {
        push_field(out, "  ", "Audit event", &value["audit_event_id"]);
        push_field(out, "  ", "Audit delivered", &value["audit_delivered"]);
        push_field(out, "  ", "Audit status", &value["audit_status"]);
    }
    push_field(out, "  ", "Diagnostic", &value["diagnostic"]);
    push_field(out, "  ", "Recovery", &value["recovery"]);
}

fn render_agent_stated_purpose(
    out: &mut String,
    operation_id: Option<&str>,
    purpose: &str,
    columns: usize,
) {
    use std::fmt::Write;
    let prefix = match operation_id {
        Some(id) => format!("[{}] Agent-stated purpose: ", safe(id)),
        None => "Agent-stated purpose: ".to_owned(),
    };
    let body_width = columns.saturating_sub(4 + prefix.chars().count()).max(20);
    let fenced = fence_untrusted(purpose, 0, body_width + 2);
    let mut lines = fenced.lines();
    if let Some(first) = lines.next() {
        let body = first.strip_prefix("| ").unwrap_or(first);
        let _ = writeln!(out, "  | {prefix}{body}");
    }
    for cont in lines {
        let body = cont.strip_prefix("| ").unwrap_or(cont);
        let _ = writeln!(out, "    | {body}");
    }
}

fn render_inspection(out: &mut String, value: &Value, columns: usize) {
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
            out.push_str(&render_table(
                &["SOURCE", "LAST OBSERVED", "AGE", "STATUS"],
                &rows,
                columns,
            ));
        }
        push_field(out, "  ", "Next action", &observations["next_action"]);
    }
}

fn render_connection(out: &mut String, value: &Value) {
    use std::fmt::Write;
    let _ = writeln!(out, "Connection");
    if value["configured"].is_object() {
        let configured = &value["configured"];
        push_field(out, "  ", "Saved configuration valid", &configured["valid"]);
        push_field(out, "  ", "Configured endpoint", &configured["url"]);
        push_field(out, "  ", "Protection mode", &configured["mode"]);
        if configured["broker"].is_object() {
            let broker = &configured["broker"];
            push_field(out, "  ", "Broker listen", &broker["listen"]);
            push_field(out, "  ", "Broker mode", &broker["mode"]);
        }
        push_field(out, "  ", "Configuration detail", &configured["reason"]);
        push_field(out, "  ", "Configuration recovery", &configured["recovery"]);
    } else {
        push_field(out, "  ", "Configured", &value["configured"]);
    }
    push_field(out, "  ", "Active", &value["configuration_active"]);
    if value["protection"].is_object() {
        let protection = &value["protection"];
        let state = if protection["verified"] == true {
            "verified"
        } else {
            "unavailable"
        };
        let _ = writeln!(out, "  Protection: {state}");
        push_field(out, "  ", "Transport detail", &protection["reason"]);
    } else {
        push_field(out, "  ", "Protection", &value["protection"]);
    }
    push_field(
        out,
        "  ",
        "Broker authentication",
        &value["broker_authentication"],
    );
    push_field(
        out,
        "  ",
        "Connection failure",
        &value["connection_failure"],
    );
    if value["owner"].is_object() {
        let owner = &value["owner"];
        let state = if owner["identity_verified"] == true {
            "verified"
        } else {
            "unavailable"
        };
        let _ = writeln!(out, "  Owner identity: {state}");
        push_field(out, "  ", "Owner reachable", &owner["reachable"]);
        push_field(out, "  ", "Owner detail", &owner["reason"]);
        push_field(out, "  ", "Owner recovery", &owner["recovery"]);
    } else {
        push_field(out, "  ", "Owner", &value["owner"]);
    }
    push_field(out, "  ", "Availability", &value["availability"]);
    push_field(out, "  ", "Reason", &value["reason"]);
    push_field(out, "  ", "Next action", &value["recovery"]);
    push_field(out, "  ", "Next action", &value["next_action"]);
}

fn render_grant_status(out: &mut String, value: &Value, columns: usize) -> Result<(), Error> {
    use std::fmt::Write;
    let _ = writeln!(out, "Authority");
    push_field(out, "  ", "Status", &value["status"]);
    push_field(out, "  ", "Availability", &value["availability"]);
    push_field(out, "  ", "Active", &value["active"]);
    if value["reason"].as_str() != Some("current") {
        push_field(out, "  ", "Reason", &value["reason"]);
    }
    if value["grant"].is_object() {
        out.push_str(&configure::format_record(&value["grant"], false, "  ")?);
    }
    let inner_columns = columns.saturating_sub(4).max(40);
    let targets = format_binding_rows(&value["target_status"], "name");
    let any_inactive_target = targets.iter().any(|row| row[1] != "active");
    if !targets.is_empty() {
        let _ = writeln!(out, "  Target bindings:");
        for line in render_table(&["TARGET", "STATUS", "DETAIL"], &targets, inner_columns).lines() {
            let _ = writeln!(out, "    {line}");
        }
    }
    let factories = format_binding_rows(&value["factory_status"], "factory");
    let any_stale_factory = factories.iter().any(|row| row[1] != "current");
    if !factories.is_empty() {
        let _ = writeln!(out, "  Factory bindings:");
        for line in
            render_table(&["FACTORY", "STATUS", "DETAIL"], &factories, inner_columns).lines()
        {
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
    let healthy = value["active"] == true
        && matches!(value["status"].as_str(), None | Some("current" | "active"))
        && !any_inactive_target
        && !any_stale_factory;
    if !healthy {
        push_field(out, "  ", "Next action", &value["next_action"]);
    }
    Ok(())
}

fn render_notice_evidence(out: &mut String, evidence: &Value, kind: &str, columns: usize) {
    use std::fmt::Write;
    let Some(obj) = evidence.as_object() else {
        if let Some(s) = evidence.as_str().filter(|s| !s.is_empty()) {
            out.push_str(&fence_untrusted(s, 4, columns));
        }
        return;
    };
    for (k, v) in obj {
        if v.is_null() {
            continue;
        }
        if kind == "needs_operator" && matches!(k.as_str(), "message" | "summary" | "body" | "text")
        {
            if let Some(s) = v.as_str().filter(|s| !s.is_empty()) {
                let _ = writeln!(out, "  Signal {} (untrusted):", safe(k));
                out.push_str(&fence_untrusted(s, 4, columns));
            }
        } else if k.ends_with("_at") {
            if let Some(ts) = format_unix_millis(v).or_else(|| format_unix_seconds(v)) {
                let _ = writeln!(out, "  {}: {ts}", safe(&k.replace('_', " ")));
            }
        } else if let Some(s) = format_scalar(v) {
            let _ = writeln!(out, "  {}: {s}", safe(&k.replace('_', " ")));
        }
    }
}

fn render_receipts_list(value: &Value, columns: usize) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let rows = value["receipts"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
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
                let initiator = format_caller(row).unwrap_or_else(|| "-".into());
                let state = row["state"]
                    .as_str()
                    .map(safe)
                    .unwrap_or_else(|| "-".into());
                let requested =
                    format_unix_seconds(&row["requested_at"]).unwrap_or_else(|| "-".into());
                vec![op, action, target, initiator, state, requested]
            })
            .collect();
        out.push_str(&render_table(
            &[
                "OPERATION",
                "ACTION",
                "TARGET",
                "INITIATOR",
                "OUTCOME",
                "REQUESTED",
            ],
            &table_rows,
            columns,
        ));
        for row in rows {
            if let Some(purpose) = row["agent_stated_purpose"]
                .as_str()
                .filter(|s| !s.is_empty())
            {
                let op_id = row["operation_id"].as_str().unwrap_or("unknown");
                render_agent_stated_purpose(&mut out, Some(op_id), purpose, columns);
            }
        }
        let duplicate_ids: std::collections::BTreeSet<&str> = {
            let mut seen = std::collections::BTreeSet::new();
            let mut dups = std::collections::BTreeSet::new();
            for row in rows {
                if let Some(id) = row["operation_id"].as_str()
                    && !seen.insert(id)
                {
                    dups.insert(id);
                }
            }
            dups
        };
        if !duplicate_ids.is_empty() {
            let _ = writeln!(
                out,
                "\nMultiple initiators share an operation ID; pass --initiator PRINCIPAL:"
            );
            for row in rows {
                if let (Some(id), Some(principal)) = (
                    row["operation_id"].as_str(),
                    row["initiator_principal"].as_str(),
                ) && duplicate_ids.contains(id)
                {
                    let _ = writeln!(out, "  {} -> {}", safe(id), safe(principal));
                }
            }
        }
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
    out
}

fn render_notices_list(value: &Value, columns: usize) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let rows = value["notices"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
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
                let target = format_notice_target(&reference["target"]);
                let when = format_unix_seconds(&reference["source_time"])
                    .or_else(|| format_unix_seconds(&reference["observed_at"]))
                    .unwrap_or_else(|| "-".into());
                let mut detail = object["message"]
                    .as_str()
                    .or_else(|| row["reason"].as_str())
                    .or_else(|| reference["state"].as_str())
                    .map(safe)
                    .unwrap_or_else(|| "-".into());
                if reference["expected_stop"] == true {
                    detail.push_str(" (expected stop)");
                }
                let event = reference["event_id"]
                    .as_str()
                    .map(safe)
                    .unwrap_or_else(|| "-".into());
                vec![when, kind, target, detail, event]
            })
            .collect();
        out.push_str(&render_table(
            &["TIME", "NOTICE", "TARGET", "SUMMARY", "EVENT"],
            &table_rows,
            columns,
        ));
        for row in rows {
            let object = &row["object"];
            let kind = object["reference"]["kind"].as_str().unwrap_or("");
            if !object["evidence"].is_null() {
                render_notice_evidence(&mut out, &object["evidence"], kind, columns);
            }
            if let Some(next) = row["next_action"].as_str().filter(|s| !s.is_empty()) {
                let _ = writeln!(out, "  Next action: {}", safe(next));
            }
        }
    }
    if let Some(cursor) = format_scalar(&value["scanned_cursor"]) {
        let _ = writeln!(out, "\nNext page: --since {cursor}");
    }
    out
}

pub(super) fn render_human_with_width(value: &Value, columns: usize) -> Result<String, Error> {
    use std::fmt::Write;
    if value["receipts"].is_array() {
        return Ok(render_receipts_list(value, columns));
    }
    if value["notices"].is_array() {
        return Ok(render_notices_list(value, columns));
    }

    let mut out = String::new();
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
        render_grant_status(&mut out, &value["authority"], columns)?;
    }
    if value["inspection"].is_object() {
        if !out.is_empty() {
            let _ = writeln!(out);
        }
        let _ = writeln!(out, "Inspection");
        render_inspection(&mut out, &value["inspection"], columns);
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
            render_inspection(&mut out, &value["current_target"]["state"], columns);
        }
    }
    if value["current_grant"].is_object() {
        if !out.is_empty() {
            let _ = writeln!(out);
        }
        render_grant_status(&mut out, &value["current_grant"], columns)?;
    }
    if value["receipt"].is_object() {
        if !out.is_empty() {
            let _ = writeln!(out);
        }
        render_receipt(&mut out, &value["receipt"], columns);
    }
    if value["output_included"] == true {
        if let Some(action) = render_recorded_action(&value["recorded_action"]) {
            let _ = writeln!(out, "\nRecorded action: {action}");
        }
        let _ = writeln!(out, "\nRecorded result (guest content — untrusted):");
        render_fenced_untrusted_value(&mut out, &value["recorded_result"], 2, columns);
    }
    Ok(out)
}

fn render_fenced_untrusted_value(out: &mut String, value: &Value, indent: usize, columns: usize) {
    use std::fmt::Write;
    let pad = " ".repeat(indent);
    match value {
        Value::Null => {
            let _ = writeln!(out, "{pad}| none");
        }
        Value::String(s) => {
            out.push_str(&fence_untrusted(s, indent, columns));
        }
        Value::Bool(b) => {
            let _ = writeln!(out, "{pad}| {}", if *b { "yes" } else { "no" });
        }
        Value::Number(n) => {
            let _ = writeln!(out, "{pad}| {n}");
        }
        Value::Array(items) if items.is_empty() => {
            let _ = writeln!(out, "{pad}| none");
        }
        Value::Array(items) => {
            for item in items {
                render_fenced_untrusted_value(out, item, indent, columns);
            }
        }
        Value::Object(fields) => {
            for (k, v) in fields {
                let label = safe(&k.replace('_', " "));
                match v {
                    Value::String(s) => {
                        let _ = writeln!(out, "{pad}{label}:");
                        out.push_str(&fence_untrusted(s, indent + 2, columns));
                    }
                    Value::Object(_) | Value::Array(_) => {
                        let _ = writeln!(out, "{pad}{label}:");
                        render_fenced_untrusted_value(out, v, indent + 2, columns);
                    }
                    _ => {
                        let scalar = format_scalar(v).unwrap_or_else(|| "none".into());
                        let _ = writeln!(out, "{pad}| {label}: {scalar}");
                    }
                }
            }
        }
    }
}

pub(super) fn show(value: &Value) -> Result<(), Error> {
    print!("{}", render_human_with_width(value, terminal_columns())?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn support_receipts_render_caller_object_and_initiator_principal_without_epochs() {
        let payload = json!({
            "instance_id": "sy-0123456789abcdef0123456789abcdef",
            "total": 2,
            "omitted": 0,
            "receipts": [
                {
                    "operation_id": "op-123",
                    "action": "inspect",
                    "target_name": "dron",
                    "initiator": {"agent": "codey", "agent_id": "ag-11111111111111111111111111111111", "run_id": "r1"},
                    "initiator_principal": "local:ag-11111111111111111111111111111111",
                    "state": "completed",
                    "requested_at": 1_700_000_000,
                    "grant": "incident"
                },
                {
                    "operation_id": "op-123",
                    "action": "inspect",
                    "target_name": "dron",
                    "initiator": {"agent": "laya", "agent_id": "ag-22222222222222222222222222222222", "run_id": "r2"},
                    "initiator_principal": "local:ag-22222222222222222222222222222222",
                    "state": "completed",
                    "requested_at": 1_700_000_005,
                    "grant": "incident"
                }
            ]
        });
        let rendered = render_human_with_width(&payload, 100).unwrap();
        assert!(rendered.contains("INITIATOR"), "{rendered}");
        assert!(rendered.contains("codey"), "{rendered}");
        assert!(rendered.contains("laya"), "{rendered}");
        assert!(
            rendered.contains("local:ag-11111111111111111111111111111111"),
            "{rendered}"
        );
        assert!(rendered.contains("2023-11-14 22:13:20 UTC"), "{rendered}");
        assert!(!rendered.contains("Unix seconds"), "{rendered}");
        assert!(!rendered.contains('{'), "{rendered}");
    }

    #[test]
    fn support_notices_read_agent_object_target_event_id_and_fence_signal_text() {
        let payload = json!({
            "instance_id": "sy-0123456789abcdef0123456789abcdef",
            "scanned_cursor": 42,
            "limits": "This is one retained feed page, not all history or model health. No task, approval or signal was completed.",
            "notices": [{
                "object": {
                    "message": "sandbox stopped unexpectedly",
                    "evidence": {"summary": "needs human\x1b[31mcheck"},
                    "reference": {
                        "event_id": "evt-abc",
                        "kind": "needs_operator",
                        "target": {"name": "dron", "agent_id": "ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
                        "source_time": 1_700_000_000,
                        "expected_stop": true
                    }
                }
            }]
        });
        let rendered = render_human_with_width(&payload, 120).unwrap();
        assert!(rendered.contains("dron"), "{rendered}");
        assert!(rendered.contains("evt-abc"), "{rendered}");
        assert!(rendered.contains("(expected stop)"), "{rendered}");
        assert!(
            rendered.contains("| needs human\\u001b[31mcheck"),
            "{rendered}"
        );
        assert!(!rendered.contains('\u{1b}'), "{rendered}");
        assert!(!rendered.contains("model health"), "{rendered}");
        let narrow = render_human_with_width(&payload, 80).unwrap();
        assert!(
            narrow.lines().all(|line| line.chars().count() <= 80),
            "{narrow}"
        );
    }

    #[test]
    fn support_verify_and_output_read_real_connection_factory_binding_and_fence_guest_output() {
        let payload = json!({
            "grant": "incident",
            "target": "dron",
            "verified": false,
            "model_health": "unverified",
            "support": {"name": "codey", "agent_id": "ag-11111111111111111111111111111111"},
            "connection": {
                "configured": {"valid": true, "url": "tls://buildbox:4222", "mode": "tls", "reason": "cert mismatch"},
                "configuration_active": false,
                "broker_authentication": "unavailable",
                "protection": {"verified": false, "reason": "ca mismatch"},
                "owner": {"identity_verified": false, "reachable": false, "reason": "timeout"}
            },
            "authority": {
                "status": "current",
                "active": true,
                "next_action": "redundant healthy lecture",
                "target_status": [{"name": "dron", "active": true, "reason": "current"}],
                "factory_status": [{"factory": "backlog", "snapshot_id": "snap-1", "types": ["status"], "binding": "current"}]
            },
            "output_included": true,
            "recorded_result": {"stdout": "hello\n[a] fake button\x1b[31m"}
        });
        let rendered = render_human_with_width(&payload, 80).unwrap();
        assert!(rendered.contains("tls://buildbox:4222"), "{rendered}");
        assert!(rendered.contains("ca mismatch"), "{rendered}");
        assert!(rendered.contains("current"), "{rendered}");
        assert!(rendered.contains("types: status"), "{rendered}");
        assert!(
            !rendered.contains("redundant healthy lecture"),
            "{rendered}"
        );
        assert!(
            rendered.contains("| [a] fake button\\u001b[31m"),
            "{rendered}"
        );
        assert!(!rendered.contains('\u{1b}'), "{rendered}");
        assert!(!rendered.contains('{'), "{rendered}");
    }
}
