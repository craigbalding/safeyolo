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
    let limits = &execution["resources"];
    let mut lines = vec![
        format!(
            "Host work for {} | approval record: {}",
            quoted(agent)?,
            quoted(text(&view["status"]))?
        ),
        format!(
            "Target: {} | UID {}; groups {}",
            quoted(binding["target_id"].as_str()?)?,
            account["principal"].as_str()?.parse::<u32>().ok()?,
            joined(&account["groups"])?
        ),
        "Computer/account display names: unavailable in this assessment.".into(),
        format!(
            "Control connection: certificate-pinned HTTPS {}:{} (not application authentication)",
            quoted(transport["host"].as_str()?)?,
            transport["port"]
        ),
        format!(
            "Task access: {} to {}{}",
            review_time(&grant["not_before"]),
            review_time(&grant["expires_at"]),
            if grant["expires_at"].as_i64()? <= time::OffsetDateTime::now_utc().unix_timestamp() {
                " (EXPIRED; this proposal cannot provide current task access)"
            } else {
                ""
            }
        ),
        "Additional access: run task code, probe selected endpoints, read results and cancel jobs."
            .into(),
    ];
    let model =
        &binding["enforcement_and_effects"]["effective_authority"]["native_authority"]["model"];
    if let Some(rules) = model["rules"].as_object() {
        lines.push("What task code could do with these permissions:".into());
        if rules.is_empty() {
            lines.push(
                "  UNKNOWN: no combined effect findings. Missing findings do not establish safety."
                    .into(),
            );
        }
        for rule in rules.values() {
            lines.push(format!(
                "  {}: {}",
                if rule["status"] == "match" {
                    "Could"
                } else {
                    text(&rule["status"])
                },
                quoted(rule["consequence"].as_str()?)?
            ));
        }
    } else {
        lines.push("Combined consequences: UNKNOWN; shared authority assessment unavailable. Missing findings do not establish safety.".into());
    }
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
    let destinations = execution["network"]["destinations"].as_array()?;
    lines.push(if destinations.is_empty() {
        "Requested outgoing TCP connections: none.".into()
    } else {
        format!(
            "Requested outgoing TCP destinations: {}",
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
        "Requested TCP listeners (accept and respond): {}",
        if listeners.is_empty() {
            "none".into()
        } else {
            listeners.join(", ")
        }
    ));
    lines.push("Listener addresses/ports describe the plan; broader network mode does not enforce those restrictions. See the recorded native directions below.".into());
    let enforcement = &binding["recorded_target_network_enforcement"];
    lines.push(format!(
        "Recorded native network restrictions ({}; not a live observation):",
        review_time(&enforcement["enrolled_at"])
    ));
    let mut seen = Vec::new();
    if let Some(reports) = enforcement["operations"].as_object() {
        for (operation, report) in reports {
            if operation == "endpoint-inspect" {
                continue;
            }
            if !seen.contains(&report) {
                lines.push(format!("  {}:", quoted(operation)?));
                for sentence in strings(report)? {
                    lines.push(format!("  {}", quoted(sentence)?));
                }
                seen.push(report);
            }
        }
    }
    if seen.is_empty() {
        lines.push("  UNKNOWN: no recorded native network restrictions. Selectors alone prove no enforcement.".into());
    }
    lines.extend([
        "These are potential effects if code uses the permissions together. Future code gets these permissions, not just the agent's example behavior.".into(),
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
        "Current observations: binding/application readiness, forwarding, persistence mechanisms and audience reach are unobserved; application authentication is not established.".into(),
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
    if let Some(intent) = binding["agent_interpretation_of_intent"].as_object() {
        lines.push(
            "Agent interpretation — UNTRUSTED (not a restriction on the authority above):".into(),
        );
        for (key, value) in intent {
            let value = value.as_str()?;
            let visible: String = value.chars().take(512).collect();
            lines.push(format!(
                "  {}: {}{}",
                quoted(key)?,
                quoted(&visible)?,
                if visible.len() < value.len() {
                    " [truncated; full context in --json]"
                } else {
                    ""
                }
            ));
        }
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

pub(super) fn option_effect<'a>(option: &'a Value, compact: bool) -> &'a str {
    if compact && option["id"] == "apply" {
        "Save and activate this exact policy; task expiry and current validation still apply"
    } else {
        text(&option["effect"])
    }
}
