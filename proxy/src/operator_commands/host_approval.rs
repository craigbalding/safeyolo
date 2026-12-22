//! Decision view for a host grant; the canonical assessment remains in details.
use super::*;

fn strings(value: &Value) -> Option<Vec<&str>> {
    value.as_array()?.iter().map(Value::as_str).collect()
}

fn joined(value: &Value) -> Option<String> {
    Some(
        strings(value)?
            .into_iter()
            .map(quoted)
            .collect::<Option<Vec<_>>>()?
            .join(", "),
    )
}

fn quoted(value: &str) -> Option<String> {
    context_json(&json!(value)).ok()
}

fn compact_json(value: &Value) -> Option<String> {
    Some(
        context_json(value)
            .ok()?
            .lines()
            .map(str::trim)
            .collect::<Vec<_>>()
            .join(" "),
    )
}

fn amount(bytes: u64) -> String {
    for (unit, size) in [("GiB", 1 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)] {
        if bytes >= size && bytes.is_multiple_of(size) {
            return format!("{} {unit}", bytes / size);
        }
    }
    format!("{bytes} bytes")
}

/// Recognise the ordinary commissioning change, without summarising away an
/// unrelated policy edit or a different execution ceiling. Other changes keep
/// the complete review. This selects presentation only, never apply authority.
pub(super) fn summary(view: &Value) -> Option<String> {
    if view["action"]["kind"] != "policy_change" {
        return None;
    }
    let assessment = &view["assessment"];
    let before = assessment["host_operations"]["before"].as_array()?;
    let after = assessment["host_operations"]["after"].as_array()?;
    if before.iter().any(|old| !after.contains(old)) {
        // A changed or removed existing grant needs its before/after review.
        return None;
    }
    let mut added = after.iter().filter(|binding| !before.contains(binding));
    let binding = added.next()?;
    if added.next().is_some() {
        return None;
    }
    let name = binding["binding"].as_str()?;
    let grant = &binding["full_grant"];
    if !binding["independent_task_action_checks"]["adopted"]
        .as_array()?
        .is_empty()
    {
        return None;
    }
    let verbs = strings(&grant["verbs"])?;
    if verbs
        != [
            "discover", "propose", "invoke", "job", "output", "file", "cancel", "adopt", "adoption",
        ]
    {
        return None;
    }
    let agent = grant["principal"]["run"]["agent"].as_str()?;
    let resource = format!("{name}:/v1/host-execution/*");
    for change in assessment["structural_changes"].as_array()? {
        let path = strings(&change["path"])?;
        match path.as_slice() {
            ["host_bindings" | "host_catalogues", selected] if *selected == name => {}
            ["hosts", "*", "rules"] => {
                let old = change["before"].as_array()?;
                let new = change["after"].as_array()?;
                if !new.starts_with(old) || new.len() == old.len() {
                    return None;
                }
                for rule in &new[old.len()..] {
                    if *rule
                        != json!({"action":"gateway:request","resource":resource,
                        "effect":"allow","condition":{"agent":agent}})
                    {
                        return None;
                    }
                }
            }
            _ => return None,
        }
    }

    let mut execution = None;
    let mut updates = None;
    let mut budgets = None;
    let mut prefixes = Vec::new();
    for family in grant["families"].as_array()? {
        if !family["excluded"].as_array()?.is_empty()
            || family["rule"] != family["scope"]["updates"]
        {
            return None;
        }
    }
    let scopes = grant["operations"]
        .as_object()?
        .iter()
        .map(|(name, scope)| (scope, &binding["target_ceiling"][name]))
        .chain(grant["families"].as_array()?.iter().map(|family| {
            prefixes.push(family["prefix"].as_str());
            (&family["scope"], &family["rule"]["ceiling"])
        }));
    for (scope, definition) in scopes {
        let budget = scope.get("budgets")?;
        if budgets.is_some_and(|previous| previous != budget) {
            return None;
        }
        budgets = Some(budget);
        if !scope["checks"].as_array()?.is_empty() {
            return None;
        }
        let ceiling = scope["updates"].get("ceiling").unwrap_or(definition);
        let Some(current) = ceiling.get("execution") else {
            // The selected-endpoint helper has no arbitrary workload code.
            if scope["resources"] != json!(["endpoint:selected"]) || !scope["updates"].is_null() {
                return None;
            }
            continue;
        };
        if execution.is_some_and(|previous| previous != current)
            || updates.is_some_and(|previous| previous != &scope["updates"])
            || !current["delegated_services"].as_array()?.is_empty()
            || strings(&current["broader"])? != ["network_ipc"]
        {
            return None;
        }
        execution = Some(current);
        updates = Some(&scope["updates"]);
    }
    let execution = execution?;
    if !execution["network"]["ipc"].as_array()?.is_empty() {
        return None;
    }
    let updates = updates?;
    let budgets = budgets?;
    let prefixes = prefixes.into_iter().collect::<Option<Vec<_>>>()?;
    let transport = &binding["target_transport"];
    if transport["transport"] != "https" || transport["certificate_pem"].as_str()?.is_empty() {
        return None;
    }
    let account = &execution["identity"];
    // Numeric UID excludes Windows account/SID authority. Linux and macOS
    // derive their separate TCP direction gates from these structured fields.
    // This describes the profile, never infers current enforcement from prose.
    let uid = account["principal"].as_str()?.parse::<u32>().ok()?;
    let network: safeyolo_host_executor::Network =
        serde_json::from_value(execution["network"].clone()).ok()?;
    if network.listener_handoff.is_some()
        || network
            .destinations
            .iter()
            .any(|d| !matches!(d.transport, safeyolo_host_executor::NetworkTransport::Tcp))
        || network
            .listeners
            .iter()
            .any(|l| !matches!(l.transport, safeyolo_host_executor::NetworkTransport::Tcp))
    {
        return None;
    }
    let limits = &execution["resources"];
    let mut lines = vec![format!(
        "Host work for {} on target {}: UID {}; groups {} (display names unrecorded).",
        quoted(agent)?,
        quoted(binding["target_id"].as_str()?)?,
        uid,
        joined(&account["groups"])?
    )];
    if grant["expires_at"].as_i64()? <= time::OffsetDateTime::now_utc().unix_timestamp() {
        lines.push("EXPIRED historical proposal: the authority below does not provide current task access.".into());
    }
    lines.push("Additional authority: run task code, probe selected endpoints, read results and cancel jobs.".into());
    let mut code = format!(
        "Future operations under {}: {}; downloaded dependencies up to {}",
        prefixes
            .into_iter()
            .map(quoted)
            .collect::<Option<Vec<_>>>()?
            .join(", "),
        if updates["allow_agent_code"].as_bool()? {
            "agent-written allowed"
        } else {
            "agent-written denied"
        },
        amount(updates["agent_dependency_bytes"].as_u64()?)
    );
    if updates["allow_implementation_updates"] == true {
        code.push_str("; implementation replacements allowed");
    } else {
        code.push_str("; replacements denied");
    }
    lines.push(code);
    lines.push(format!(
        "Read (also all writable paths): {}",
        joined(&execution["filesystem"]["read"])?
    ));
    lines.push(format!(
        "Write: {}",
        joined(&execution["filesystem"]["write"])?
    ));
    lines.push(if network.destinations.is_empty() {
        "TCP profile: outgoing connections denied.".into()
    } else {
        format!(
            "TCP profile: outgoing connections permitted; declared destinations: {}",
            compact_json(&execution["network"]["destinations"])?
        )
    });
    let listeners = execution["network"]["listeners"]
        .as_array()?
        .iter()
        .map(|listener| {
            if listener["transport"] != "tcp" {
                return None;
            }
            Some(format!(
                "{}:{}",
                quoted(listener["address"].as_str()?)?,
                listener["port"].as_u64()?
            ))
        })
        .collect::<Option<Vec<_>>>()?;
    lines.push(format!(
        "TCP profile: {}. Declared listener plan: {}",
        if listeners.is_empty() {
            "listen/accept denied"
        } else {
            "listen/accept and responses permitted"
        },
        if listeners.is_empty() {
            "none".into()
        } else {
            listeners.join(", ")
        }
    ));
    lines.push("Broader network mode: do not treat the declared listener addresses/ports as enforced restrictions. Workload TCP uses the target's network controls, outside the issuing proxy.".into());
    let model =
        &binding["enforcement_and_effects"]["effective_authority"]["native_authority"]["model"];
    if let Some(rules) = model["rules"].as_object() {
        if rules.is_empty() {
            lines.push(
                "UNKNOWN: no combined effect findings. Missing findings do not establish safety."
                    .into(),
            );
        }
        for (name, rule) in rules {
            // Reword findings already matched by the shared evaluator. Do not
            // recompute their prerequisites or let intent change their status.
            let consequence = if rule["status"] == "match" {
                match name.as_str() {
                    "changed_task_execution" => {
                        "Changing task files can change current or later code, configuration and results under this account."
                    }
                    "file_disclosure_listener" => {
                        "Task code can expose readable files or functions in responses to listener clients."
                    }
                    "file_disclosure_outbound" => {
                        "Task code can send readable files through permitted outgoing connections."
                    }
                    "file_disclosure_broader_network_ipc" => {
                        "Broader mode can disclose readable data through channels the native backend permits; it does not override the TCP direction gates above."
                    }
                    _ => rule["consequence"].as_str()?,
                }
            } else {
                rule["consequence"].as_str()?
            };
            lines.push(format!(
                "{}: {}",
                if rule["status"] == "match" {
                    "Could"
                } else {
                    text(&rule["status"])
                },
                quoted(consequence)?
            ));
        }
    } else {
        lines.push("Combined consequences: UNKNOWN; shared authority assessment unavailable. Missing findings do not establish safety.".into());
    }
    let enforcement = &binding["recorded_target_network_enforcement"];
    if enforcement["operations"]
        .as_object()
        .is_some_and(|reports| {
            reports.iter().any(|(name, report)| {
                name != "endpoint-inspect"
                    && report.as_array().is_some_and(|facts| !facts.is_empty())
            })
        })
    {
        lines.push(format!("Native enforcement evidence: recorded {} (not a live observation); full report in details/JSON.", review_time(&enforcement["enrolled_at"])));
    } else {
        lines.push("UNKNOWN: no recorded native network restrictions. Selectors alone prove no enforcement.".into());
    }
    lines.extend([
        "These are potential effects if code uses the permissions together. Future code gets this authority, beyond the agent's example behavior.".into(),
        "Current enforcement, binding/application readiness, forwarding, persistence mechanisms and audience reach are unobserved; application authentication is not established.".into(),
        format!(
            "Per operation: {} calls, {} concurrent; job: {}s, {} processes, {} RAM, {} output.",
            budgets["calls"],
            budgets["concurrent"],
            budgets["timeout_seconds"],
            limits["processes"],
            amount(limits["memory_bytes"].as_u64()?),
            amount(budgets["output_bytes"].as_u64()?)
        ),
        format!("Credentials: {}", quoted(binding["credential_custody"].as_str()?)?),
        "Control connection uses certificate-pinned HTTPS; this does not authenticate the application.".into(),
        format!(
            "Task access: {} to {}{}",
            review_time(&grant["not_before"]),
            review_time(&grant["expires_at"]),
            if grant["expires_at"].as_i64()? <= time::OffsetDateTime::now_utc().unix_timestamp() {
                " (EXPIRED; this proposal cannot provide current task access)"
            } else { "" }
        ),
        "File changes/disclosures can persist. Task expiry does not undo changes or necessarily cancel an admitted job; its own deadline and explicit cancellation govern it.".into(),
        format!(
            "Eligible run refresh: {} (not expiry renewal). Approval deadline: {} (does not extend task access)",
            if grant["allow_run_refresh"] == true {
                "allowed"
            } else {
                "not granted"
            },
            review_time(&json!(
                time::OffsetDateTime::parse(
                    view["authority"]["expires_at"].as_str()?,
                    &time::format_description::well_known::Rfc3339
                )
                .ok()?
                .unix_timestamp()
            ))
        ),
    ]);
    if assessment["valid"] != true || view["reviewed_inputs_match_current"] != true {
        lines.push(
            "NOT READY: candidate invalid or review stale/unavailable. Refresh before deciding."
                .into(),
        );
    }
    if view["assessment_changed"] == true {
        lines
            .push("Assessment changed since request. Review current state before deciding.".into());
    }
    if grant["expires_at"].as_i64()? <= time::OffsetDateTime::now_utc().unix_timestamp() {
        lines.push("Next: keep saved intent/preparation. The requesting agent must recover the original setup status through the host setup owner and review current authority before another attempt; no automatic renewal or replay.".into());
    }
    // Reuse context quoting and its plain-view bound. Intent is not an input to
    // any trusted statement above, and cannot inject a heading or action.
    if let Some(value) = binding["agent_interpretation_of_intent"]["outcome"].as_str() {
        lines.push(
            "Agent interpretation — UNTRUSTED (not a restriction on the authority above):".into(),
        );
        let visible: String = value.chars().take(512).collect();
        lines.push(format!(
            "  Outcome: {}{}; full agent context in details/JSON.",
            quoted(&visible)?,
            if visible.len() < value.len() {
                " [truncated; full context in --json]"
            } else {
                ""
            }
        ));
    }
    Some(
        lines
            .into_iter()
            .map(|line| safe(&line))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n",
    )
}

pub(super) fn option_effect(option: &Value, compact: bool) -> &str {
    if compact && option["id"] == "apply" {
        "Save and activate this exact policy; task expiry and current validation still apply"
    } else {
        text(&option["effect"])
    }
}
