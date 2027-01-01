//! `DecisionRecord` projection and standing-grant reverse impact assessment for
//! pending, active, and historical operator approvals (`watch`, `approvals show`,
//! `approvals explain`, and Commander).

use std::collections::{BTreeMap, BTreeSet};

use safeyolo_operator_cli::decision_record::{
    AssessmentGap, AuthorityConflict, ComposedConsequence, DecisionEvidence, DecisionOption,
    DecisionRecord, DecisionStatus, DecisionSubject, EvidenceSection, GapKind, MODEL_VERSION,
    PrincipalRef, UntrustedContext,
};
use serde_json::{Value, json};
use time::{OffsetDateTime, UtcOffset};

use super::{
    DirectServicePermission, MAX_DEPTH, MAX_STEPS, analyze_local_mounts,
    direct_service_permissions_for_agent, matched_rules_for_principal, now_rfc3339,
    push_unique_gap, route_roughly_matches, service_display_name,
};
use crate::{
    peer_support::authority::Principal, policy::Policy, services::effects::assessment::Permission,
};

fn format_utc_minute(rfc3339: &str) -> String {
    crate::policy::parse_expiry(rfc3339)
        .map(|dt| {
            let utc = dt.to_offset(UtcOffset::UTC);
            format!(
                "{:04}-{:02}-{:02} {:02}:{:02} UTC",
                utc.year(),
                u8::from(utc.month()),
                utc.day(),
                utc.hour(),
                utc.minute()
            )
        })
        .unwrap_or_else(|| rfc3339.to_owned())
}

fn format_unix_utc_minute(seconds: i64) -> String {
    OffsetDateTime::from_unix_timestamp(seconds)
        .ok()
        .map(|utc| {
            format!(
                "{:04}-{:02}-{:02} {:02}:{:02} UTC",
                utc.year(),
                u8::from(utc.month()),
                utc.day(),
                utc.hour(),
                utc.minute()
            )
        })
        .unwrap_or_else(|| seconds.to_string())
}

fn parse_status(view: &Value) -> DecisionStatus {
    match view["status"].as_str().unwrap_or("pending") {
        "pending" => DecisionStatus::Pending,
        "challenged" => DecisionStatus::Challenged,
        "approved" => DecisionStatus::Approved,
        "rejected" => DecisionStatus::Rejected,
        "superseded" => DecisionStatus::Superseded,
        "expired" => {
            let ended_at = view["expires_at"]
                .as_str()
                .or_else(|| view["authority"]["expires_at"].as_str())
                .map(format_utc_minute)
                .or_else(|| {
                    view["expires_at"]
                        .as_i64()
                        .or_else(|| view["authority"]["expires_at"].as_i64())
                        .map(format_unix_utc_minute)
                })
                .or_else(|| view["created_at"].as_str().map(format_utc_minute))
                .unwrap_or_else(|| "unknown time".into());
            DecisionStatus::Expired { ended_at }
        }
        other => DecisionStatus::Stale {
            reason: other.replace('_', " "),
        },
    }
}

fn extract_untrusted_context(view: &Value, actor_name: &str) -> Option<UntrustedContext> {
    let raw = view["untrusted_reason_text"]
        .as_str()
        .or_else(|| view["details"]["untrusted_reason_text"].as_str())
        .or_else(|| view["action"]["request"]["untrusted_rationale"].as_str())?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let text = serde_json::from_str::<Value>(trimmed)
        .ok()
        .and_then(|parsed| parsed["context"]["reason"].as_str().map(str::to_owned))
        .unwrap_or_else(|| trimmed.to_owned());
    if text.trim().is_empty() {
        return None;
    }
    Some(UntrustedContext {
        speaker: actor_name.to_owned(),
        text: super::host::truncate_untrusted(&text, super::host::MAX_UNTRUSTED_INTENT_CHARS),
    })
}

fn local_principal_names(policy: &Policy, local_instance_id: &str) -> BTreeMap<Principal, String> {
    let mut names = BTreeMap::new();
    for (name, id) in policy.agent_identities() {
        names.insert(Principal::new(local_instance_id, id), name.to_owned());
    }
    for grant in policy.support_grants().values() {
        let supporter_instance = grant
            .support_instance_id
            .as_deref()
            .unwrap_or(local_instance_id);
        names
            .entry(Principal::new(supporter_instance, &grant.support.agent_id))
            .or_insert_with(|| grant.support.name.clone());
        for target in &grant.targets {
            names
                .entry(Principal::new(local_instance_id, &target.agent_id))
                .or_insert_with(|| target.name.clone());
        }
    }
    names
}

fn resolve_principal_ref(
    principal: &Principal,
    names: &BTreeMap<Principal, String>,
    local_instance_id: &str,
    fallback_name: Option<&str>,
) -> PrincipalRef {
    let name = names
        .get(principal)
        .map(String::as_str)
        .or(fallback_name)
        .unwrap_or(&principal.agent_id)
        .to_owned();
    if principal.instance_id == local_instance_id {
        PrincipalRef::local(
            name,
            principal.agent_id.clone(),
            principal.instance_id.clone(),
        )
    } else {
        PrincipalRef::remote(
            name,
            principal.agent_id.clone(),
            principal.instance_id.clone(),
            principal.instance_id.clone(),
        )
    }
}

#[derive(Clone, Debug)]
struct LocalEdge {
    controller: Principal,
    target: Principal,
    startup_only: bool,
}

fn build_local_control_edges(
    policy: &Policy,
    local_instance_id: &str,
    gaps: &mut Vec<AssessmentGap>,
) -> Vec<LocalEdge> {
    let mut edges = Vec::new();
    for grant in policy.support_grants().values() {
        if !grant.active() || !grant.guest_admin {
            continue;
        }
        let supporter_instance = grant
            .support_instance_id
            .as_deref()
            .unwrap_or(local_instance_id);
        let controller = Principal::new(supporter_instance, &grant.support.agent_id);
        for target in &grant.targets {
            let target_principal = Principal::new(local_instance_id, &target.agent_id);
            edges.push(LocalEdge {
                controller: controller.clone(),
                target: target_principal,
                startup_only: false,
            });
        }
    }
    let mounts = analyze_local_mounts(policy, local_instance_id);
    for gap in mounts.gaps {
        push_unique_gap(gaps, gap);
    }
    for startup in mounts.startup_controls {
        edges.push(LocalEdge {
            controller: startup.controller,
            target: startup.target,
            startup_only: true,
        });
    }
    edges
}

fn bounded_closure(
    edges: &[LocalEdge],
) -> (BTreeMap<(Principal, Principal), Vec<LocalEdge>>, bool) {
    let mut adj: BTreeMap<Principal, Vec<LocalEdge>> = BTreeMap::new();
    let mut roots: BTreeSet<Principal> = BTreeSet::new();
    for edge in edges {
        roots.insert(edge.controller.clone());
        adj.entry(edge.controller.clone())
            .or_default()
            .push(edge.clone());
    }
    let mut closure: BTreeMap<(Principal, Principal), Vec<LocalEdge>> = BTreeMap::new();
    let mut remaining_steps = MAX_STEPS;
    let mut truncated = false;

    for root in roots {
        let mut visited: BTreeSet<Principal> = BTreeSet::from([root.clone()]);
        let mut queue: std::collections::VecDeque<(Principal, Vec<LocalEdge>)> =
            std::collections::VecDeque::from([(root.clone(), Vec::new())]);
        while let Some((holder, path)) = queue.pop_front() {
            for edge in adj.get(&holder).into_iter().flatten() {
                if remaining_steps == 0 {
                    return (closure, true);
                }
                remaining_steps -= 1;
                if visited.contains(&edge.target) {
                    continue;
                }
                if path.len() >= MAX_DEPTH {
                    truncated = true;
                    continue;
                }
                let mut next_path = path.clone();
                next_path.push(edge.clone());
                visited.insert(edge.target.clone());
                closure.insert((root.clone(), edge.target.clone()), next_path.clone());
                queue.push_back((edge.target.clone(), next_path));
            }
        }
    }
    (closure, truncated)
}

fn proposed_service_permissions(policy: &Policy, action: &Value) -> Vec<DirectServicePermission> {
    let Some(service_name) = action["service"].as_str() else {
        return Vec::new();
    };
    let Some(cap_name) = action["capability"].as_str() else {
        return Vec::new();
    };
    let agent_name = action["agent"].as_str().unwrap_or("agent");
    let Some(registry) = policy.gateway().and_then(|g| g.registry()) else {
        return Vec::new();
    };
    let Some(service) = registry.services.get(service_name) else {
        return Vec::new();
    };
    let Some(capability) = service.capabilities.get(cap_name) else {
        return Vec::new();
    };
    let Some(model) = &service.effect_model else {
        return Vec::new();
    };

    let mut bindings = serde_json::Map::new();
    if let Some(repo) = action["github_repository"].as_str()
        && let Some((owner, name)) = repo.split_once('/')
    {
        bindings.insert("owner".into(), json!(owner));
        bindings.insert("repository".into(), json!(name));
    }
    if let Some(raw_bindings) = action["bindings"]
        .as_object()
        .or_else(|| action["bound_values"].as_object())
    {
        for (k, v) in raw_bindings {
            bindings.insert(k.clone(), v.clone());
        }
    }

    let mut permissions = Vec::new();
    if let Some(contract) = capability.contract.as_ref().filter(|c| c.is_grantable()) {
        let requested_ops: Option<BTreeSet<&str>> = action["grantable_operations"]
            .as_array()
            .map(|items| items.iter().filter_map(Value::as_str).collect());
        for op_name in model.operations.keys() {
            let Some((enf_name, mapping)) = model.enforcement.iter().find(|(_, mapping)| {
                mapping.capability == cap_name && mapping.operation == *op_name
            }) else {
                continue;
            };
            let contract_op_name = mapping.contract_operation_name();
            if !contract
                .grantable_operations()
                .any(|op| op.name == contract_op_name)
            {
                continue;
            }
            if let Some(requested) = &requested_ops
                && !requested.contains(contract_op_name)
            {
                continue;
            }
            permissions.push(Permission {
                id: format!("proposed:{agent_name}:{service_name}:{cap_name}:{op_name}"),
                operation: op_name.clone(),
                enforcement: Some(enf_name.clone()),
                bindings: bindings.clone(),
                path_arguments: BTreeMap::new(),
                native_arguments: BTreeMap::new(),
                unresolved: Vec::new(),
                proposed: true,
            });
        }
    } else {
        let method_filter = action["method"].as_str();
        let path_filter = action["path"].as_str();
        for (op_name, op) in &model.operations {
            let matches_route = capability.routes.iter().any(|route| {
                let route_matches_op = route
                    .methods
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case(&op.method))
                    && route_roughly_matches(&route.path, &op.path);
                if !route_matches_op {
                    return false;
                }
                if action["kind"] == "gateway_route" {
                    if let Some(method) = method_filter
                        && !crate::services::method_matches(method, &route.methods)
                    {
                        return false;
                    }
                    if let Some(path) = path_filter
                        && !crate::services::resource_matches(path, &route.path)
                    {
                        return false;
                    }
                }
                true
            });
            if !matches_route {
                continue;
            }
            let enforcement = model
                .enforcement
                .iter()
                .find(|(_, mapping)| {
                    mapping.capability == cap_name && mapping.operation == *op_name
                })
                .map(|(enf_name, _)| enf_name.clone());
            permissions.push(Permission {
                id: format!("proposed:{agent_name}:{service_name}:{cap_name}:{op_name}"),
                operation: op_name.clone(),
                enforcement,
                bindings: bindings.clone(),
                path_arguments: BTreeMap::new(),
                native_arguments: BTreeMap::new(),
                unresolved: Vec::new(),
                proposed: true,
            });
        }
    }
    if permissions.is_empty() {
        return Vec::new();
    }
    vec![DirectServicePermission {
        service_name: service_name.to_owned(),
        capability_name: cap_name.to_owned(),
        capability_description: human_capability_summary(policy, service_name, cap_name),
        scope_labels: Vec::new(),
        permissions,
    }]
}

#[allow(clippy::too_many_arguments)]
fn collect_reverse_standing_grant_impact(
    policy: &Policy,
    local_instance_id: &str,
    target_agent: &str,
    target_agent_id: &str,
    action: &Value,
    for_explanation: bool,
    consequences: &mut Vec<ComposedConsequence>,
    new_chains: &mut Vec<String>,
    gaps: &mut Vec<AssessmentGap>,
    analysis_complete: &mut bool,
) {
    if target_agent.is_empty() || target_agent_id.is_empty() {
        return;
    }
    let gaps_before = gaps.len();
    let names = local_principal_names(policy, local_instance_id);
    let edges = build_local_control_edges(policy, local_instance_id, gaps);
    if gaps.len() > gaps_before {
        *analysis_complete = false;
    }
    let (closure, truncated) = bounded_closure(&edges);
    if truncated {
        *analysis_complete = false;
        push_unique_gap(
            gaps,
            AssessmentGap {
                kind: GapKind::BudgetReached,
                message: "Authority graph traversal reached its step/depth budget; reverse standing-grant impact may be incomplete.".into(),
            },
        );
    }

    let target_principal = Principal::new(local_instance_id, target_agent_id);
    let target_ref = resolve_principal_ref(
        &target_principal,
        &names,
        local_instance_id,
        Some(target_agent),
    );

    let proposed_perms = proposed_service_permissions(policy, action);

    let agent_name_for = |principal: &Principal| -> Option<&str> {
        if principal.instance_id == local_instance_id {
            names.get(principal).map(String::as_str)
        } else {
            None
        }
    };

    // 1. Check target's own newly composed effects when adding proposed service permissions.
    if !proposed_perms.is_empty() {
        let before = direct_service_permissions_for_agent(policy, target_agent);
        let mut after = before.clone();
        after.extend(proposed_perms.iter().cloned());
        let (before_rules, before_ok) = matched_rules_for_principal(policy, &before, gaps);
        let (after_rules, after_ok) = matched_rules_for_principal(policy, &after, gaps);
        if !before_ok || !after_ok {
            *analysis_complete = false;
        }
        for ((service_name, rule_id, scope_opt), consequence) in after_rules {
            if before_rules.contains_key(&(
                service_name.clone(),
                rule_id.clone(),
                scope_opt.clone(),
            )) {
                continue;
            }
            let scope_suffix = if for_explanation {
                String::new()
            } else {
                scope_opt
                    .as_deref()
                    .map(|s| format!(" on {s}"))
                    .unwrap_or_default()
            };
            let headline = format!(
                "Combined with {}'s existing access, {} can {}{}",
                target_ref.display_name(),
                target_ref.display_name(),
                consequence.trim_end_matches('.'),
                scope_suffix
            );
            new_chains.push(format!(
                "+ {} -> {} ({}{})",
                target_ref.display_name(),
                service_display_name(&service_name),
                rule_id,
                scope_suffix
            ));
            consequences.push(ComposedConsequence {
                headline,
                detail: None,
                chain: vec![target_ref.display_name(), rule_id.clone()],
                rule_id: Some(rule_id),
            });
        }
    }

    // 2. Find every controller M that holds standing control over target_agent.
    let mut controllers: Vec<(&Principal, &Vec<LocalEdge>)> = closure
        .iter()
        .filter_map(|((controller, target), path)| {
            (target == &target_principal && controller != &target_principal)
                .then_some((controller, path))
        })
        .collect();
    controllers.sort_by(|(a, _), (b, _)| a.cmp(b));

    let mut seen_headlines = BTreeSet::new();
    for (controller, path) in controllers {
        let controller_ref = resolve_principal_ref(controller, &names, local_instance_id, None);
        let via_startup = path.iter().any(|edge| edge.startup_only);
        let relation = if via_startup {
            format!("can edit {}'s startup files", target_ref.display_name())
        } else {
            format!("has full VM control over {}", target_ref.display_name())
        };
        let headline = format!(
            "{} also gets this access ({relation})",
            controller_ref.display_name()
        );
        let mut chain_nodes = vec![controller_ref.display_name()];
        for edge in path {
            let hop = resolve_principal_ref(&edge.target, &names, local_instance_id, None);
            chain_nodes.push(hop.display_name());
        }
        new_chains.push(format!(
            "+ {} (via existing standing control)",
            chain_nodes.join(" -> ")
        ));
        if seen_headlines.insert(headline.clone()) {
            consequences.push(ComposedConsequence {
                headline,
                detail: None,
                chain: chain_nodes.clone(),
                rule_id: None,
            });
        }

        // Cross-principal EffectModel composition for controller M!
        if !proposed_perms.is_empty() {
            let mut m_before = Vec::new();
            if let Some(m_name) = agent_name_for(controller) {
                m_before.extend(direct_service_permissions_for_agent(policy, m_name));
            } else {
                *analysis_complete = false;
                push_unique_gap(
                    gaps,
                    AssessmentGap {
                        kind: GapKind::OwnerUnavailable,
                        message: format!(
                            "{}'s own service permissions on remote owner {} are not available locally; cross-principal effect composition may be incomplete.",
                            controller_ref.display_name(),
                            controller.instance_id
                        ),
                    },
                );
            }
            for (c, t) in closure.keys() {
                if c == controller
                    && let Some(t_name) = agent_name_for(t)
                {
                    m_before.extend(direct_service_permissions_for_agent(policy, t_name));
                }
            }
            let mut m_after = m_before.clone();
            m_after.extend(proposed_perms.iter().cloned());

            let (before_rules, before_ok) = matched_rules_for_principal(policy, &m_before, gaps);
            let (after_rules, after_ok) = matched_rules_for_principal(policy, &m_after, gaps);
            if !before_ok || !after_ok {
                *analysis_complete = false;
            }
            for ((service_name, rule_id, scope_opt), consequence) in after_rules {
                if before_rules.contains_key(&(
                    service_name.clone(),
                    rule_id.clone(),
                    scope_opt.clone(),
                )) {
                    continue;
                }
                let scope_suffix = if for_explanation {
                    String::new()
                } else {
                    scope_opt
                        .as_deref()
                        .map(|s| format!(" on {s}"))
                        .unwrap_or_default()
                };
                let headline = format!(
                    "Combined with {}'s existing access, {} can {}{}",
                    controller_ref.display_name(),
                    controller_ref.display_name(),
                    consequence.trim_end_matches('.'),
                    scope_suffix
                );
                if seen_headlines.insert(headline.clone()) {
                    let mut chain = chain_nodes.clone();
                    chain.push(format!(
                        "{}: {}",
                        service_display_name(&service_name),
                        rule_id
                    ));
                    new_chains.push(format!(
                        "+ {} -> {} ({}{})",
                        chain_nodes.join(" -> "),
                        service_display_name(&service_name),
                        rule_id,
                        scope_suffix
                    ));
                    consequences.push(ComposedConsequence {
                        headline,
                        detail: None,
                        chain,
                        rule_id: Some(rule_id),
                    });
                }
            }
        }
    }
}

fn format_git_action(service: &str, method: &str, path: &str, action: &Value) -> Option<String> {
    if let (Some(repo), Some(op)) = (
        action["github_repository"].as_str(),
        action["git_operation"].as_str(),
    ) {
        let verb = match op {
            "git-receive-pack" | "push" => "Push to",
            "git-upload-pack" | "fetch" | "clone" => "Fetch from",
            other => other,
        };
        return Some(format!("{verb} {repo}"));
    }
    if service == "github-git" {
        if let Some(repo) = path.strip_prefix('/').and_then(|rest| {
            rest.strip_suffix(".git/git-receive-pack")
                .or_else(|| rest.strip_suffix("/git-receive-pack"))
        }) {
            return Some(format!("Push to {repo}"));
        }
        if let Some(repo) = path.strip_prefix('/').and_then(|rest| {
            rest.strip_suffix(".git/git-upload-pack")
                .or_else(|| rest.strip_suffix("/git-upload-pack"))
                .or_else(|| rest.strip_suffix(".git/info/refs"))
        }) {
            return Some(format!("Fetch from {repo}"));
        }
    }
    let _ = method;
    None
}

fn format_ttl_human(seconds: u64) -> String {
    if seconds < 60 {
        format!("{seconds} seconds")
    } else if seconds == 60 {
        "1 minute".into()
    } else if seconds < 3600 {
        format!("{} minutes", seconds / 60)
    } else if seconds == 3600 {
        "1 hour".into()
    } else if seconds.is_multiple_of(3600) {
        format!("{} hours", seconds / 3600)
    } else {
        format!("{}h {}m", seconds / 3600, (seconds % 3600) / 60)
    }
}

fn capability_human_label(capability: &str) -> String {
    match capability {
        "read" => "read access".into(),
        "publish_candidate" => "open PRs and push branches".into(),
        "ci_checks" => "publish CI check results".into(),
        other => other.replace('_', " "),
    }
}

fn current_service_replacement(
    policy: &Policy,
    agent: &str,
    service: &str,
    new_capability: &str,
    offered_credentials: &[&str],
) -> (Option<String>, Option<String>) {
    let Some(gateway) = policy.gateway() else {
        return (None, None);
    };
    let existing_caps = gateway.agent_authorized_capabilities(agent, service);
    let others: Vec<String> = existing_caps
        .into_iter()
        .filter(|cap| cap != new_capability)
        .map(|cap| capability_human_label(&cap))
        .collect();
    if others.is_empty() {
        return (None, None);
    }
    let service_label = service_display_name(service);
    let existing_cred = policy
        .service_credential(agent, service)
        .unwrap_or_default();
    let standing_ephemeral = gateway.service_entry_is_ephemeral(agent, service);
    let all_match_existing_cred = !standing_ephemeral
        && match offered_credentials {
            [] => existing_cred.is_empty(),
            many => many.iter().all(|c| *c == existing_cred),
        };
    if all_match_existing_cred {
        (
            None,
            Some(format!(
                "Existing {service_label} access ({}) is kept on persistent approval; timed or work-scoped approval replaces it.",
                others.join(", ")
            )),
        )
    } else {
        (
            Some(format!(
                "{agent}'s current {service_label} access ({})",
                others.join(", ")
            )),
            None,
        )
    }
}

fn human_capability_summary(policy: &Policy, service: &str, capability: &str) -> String {
    let _ = policy;
    format!(
        "{}: {}",
        service_display_name(service),
        capability_human_label(capability)
    )
}

fn credential_observation_summary(action: &Value) -> String {
    let set: BTreeSet<String> = action["credential_observations"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|obs| {
            let label = match obs["rule"].as_str() {
                Some("anthropic") => "Anthropic-pattern credential".to_owned(),
                Some("unknown_secret") => "Unidentified secret".to_owned(),
                _ => obs["credential_type"]
                    .as_str()
                    .unwrap_or("credential")
                    .to_owned(),
            };
            let header = obs["header"].as_str().unwrap_or("header");
            format!("{label} in {header}")
        })
        .collect();
    if set.is_empty() {
        "Unidentified credential".into()
    } else {
        set.into_iter().collect::<Vec<_>>().join(", ")
    }
}

fn build_diagnostic_allows(view: &Value) -> (Vec<String>, Vec<PrincipalRef>, String, String) {
    let grant = view["result"]
        .get("diagnostic_selection")
        .or_else(|| view["result"].get("disclosure"))
        .unwrap_or(&view["action"]["grant"]);
    let scope = grant.get("diagnostics").unwrap_or(grant);
    let subjects: Vec<PrincipalRef> = grant["targets"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|t| {
            PrincipalRef::local(
                t["name"].as_str().unwrap_or("unknown"),
                t["agent_id"].as_str().unwrap_or(""),
                "",
            )
        })
        .collect();

    let mut allows = Vec::new();
    if scope["audit"] == true {
        allows.push("Read retained audit events".into());
    }
    if scope["runtime"] == true {
        allows.push("Read current runtime observations".into());
    }
    let traffic = &scope["traffic"];
    if traffic["metadata"] == true {
        allows.push("Enumerate retained HTTP metadata".into());
    }
    if traffic["websocket"] == true {
        allows.push("Read WebSocket metadata and raw payloads in both directions".into());
    }
    if traffic["headers"] == true {
        allows.push("Read selected request and response headers by request ID".into());
    }
    if traffic["request_body"] == true {
        allows.push("Read selected request bodies by request ID".into());
    }
    if traffic["response_body"] == true {
        allows.push("Read selected response bodies by request ID".into());
    }
    for cat in scope["system_categories"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        let label = match cat {
            "coord_health" => "Coord health",
            "audit_health" => "audit health",
            "resource_summary" => "instance resource summary",
            "resource_detail" => "selected agents' retained resource details",
            "resource_instance_detail" => {
                "all agents' resource details in this instance (includes peers outside the selected agents)"
            }
            "resource_events" => "historical resource conditions",
            other => other,
        };
        allows.push(format!("Read {label}"));
    }
    for room in scope["rooms"].as_array().into_iter().flatten() {
        let rights: Vec<&str> = ["history", "membership", "attention"]
            .into_iter()
            .filter(|k| room[*k] == true)
            .collect();
        if !rights.is_empty() {
            allows.push(format!(
                "Read room {}: {}",
                room["room_id"].as_str().unwrap_or("unknown"),
                rights.join(", ")
            ));
        }
    }
    if allows.is_empty() {
        allows.push("Read selected local diagnostic data".into());
    }
    let since = scope["history"]["since"]
        .as_str()
        .unwrap_or("retained beginning");
    let until = scope["history"]["until"].as_str().unwrap_or("while active");
    let history_range = if scope["history"]["future"] == true {
        format!("{since} to {until} (includes future records)")
    } else {
        format!("{since} to {until} (fixed range)")
    };
    let duration = grant["expires_at"]
        .as_str()
        .map(|exp| format!("until {}", format_utc_minute(exp)))
        .unwrap_or_else(|| {
            if scope["snapshot"] == true {
                "one fixed collection (retained 7 days)".into()
            } else {
                "until revoked".into()
            }
        });
    (allows, subjects, history_range, duration)
}

/// Project any canonical approval view into a `DecisionRecord` with
/// standing-grant reverse impact computed against the active `Policy`.
pub fn assess_approval_record(policy: &Policy, view: &Value) -> DecisionRecord {
    assess_approval_inner(policy, view, false)
}

/// Project an approval view for `approvals explain`, preserving the trusted-only
/// explanation boundary (redacting raw route paths, custom HTTP methods, raw
/// contract binding values, and untrusted agent text).
pub fn assess_approval_explanation_record(policy: &Policy, view: &Value) -> DecisionRecord {
    assess_approval_inner(policy, view, true)
}

fn explanation_method(method: &str) -> &str {
    match method {
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "CONNECT" | "TRACE" => {
            method
        }
        _ => "[custom method omitted]",
    }
}

fn assess_approval_inner(policy: &Policy, view: &Value, for_explanation: bool) -> DecisionRecord {
    let local_instance_id = crate::peer_support::instance_id().unwrap_or_default();
    let action = &view["action"];
    let kind = action["kind"].as_str().unwrap_or("unknown");
    let status = parse_status(view);
    let approval_id = view["approval_id"]
        .as_str()
        .or_else(|| view["request_id"].as_str())
        .unwrap_or("approval");
    let actor_name = view["agent"]
        .as_str()
        .or_else(|| action["agent"].as_str())
        .unwrap_or("agent");
    let actor_id = action["agent_id"].as_str().unwrap_or("");
    let actor_ref = PrincipalRef::local(actor_name, actor_id, &local_instance_id);

    let mut allows: Vec<String> = Vec::new();
    let mut replaces: Option<String> = None;
    let mut consequences: Vec<ComposedConsequence> = Vec::new();
    let conflicts: Vec<AuthorityConflict> = Vec::new();
    let mut gaps: Vec<AssessmentGap> = Vec::new();
    let mut analysis_complete = true;
    let mut new_chains: Vec<String> = Vec::new();
    let mut extra_sections: Vec<EvidenceSection> = Vec::new();

    let (title, mut subject, check_reverse_impact) = match kind {
        "network_allow" => {
            let host = action["host"]
                .as_str()
                .or_else(|| view["approval"]["target"].as_str())
                .unwrap_or("unknown");
            let port = action["port"]
                .as_u64()
                .or_else(|| view["authority"]["port"].as_u64());
            let target_label = match port {
                Some(p) if host.contains(':') && !host.starts_with('[') => format!("[{host}]:{p}"),
                Some(p) => format!("{host}:{p}"),
                None => host.to_owned(),
            };
            let scheme = view["authority"]["scheme"]
                .as_str()
                .unwrap_or("https")
                .to_ascii_uppercase();
            allows.push(format!("Connect to {target_label} ({scheme})"));
            (
                "Network access".to_owned(),
                DecisionSubject::SingleGrant {
                    actor: actor_ref.clone(),
                    target_label,
                    target_principal: None,
                    credential: None,
                    duration: String::new(),
                },
                true,
            )
        }
        "credential_allow" => {
            let host = action["host"]
                .as_str()
                .or_else(|| view["approval"]["target"].as_str())
                .unwrap_or("unknown");
            let cred_count = action["credentials"].as_array().map_or(1, Vec::len);
            let detection = credential_observation_summary(action);
            let count = view["request_history"]["equivalent_request_count"]
                .as_u64()
                .unwrap_or(1);
            allows.push(format!(
                "Send {} to {host} (all ports, methods, and paths; {count} blocked request{})",
                if cred_count > 1 {
                    format!("these {cred_count} exact credentials")
                } else {
                    "this exact credential".to_owned()
                },
                if count == 1 { "" } else { "s" }
            ));
            if let Some(obs) = action["credential_observations"].as_array()
                && !obs.is_empty()
            {
                let lines = obs
                    .iter()
                    .map(|o| {
                        format!(
                            "{} in {} (rule {})",
                            o["credential_type"].as_str().unwrap_or("unknown"),
                            o["header"].as_str().unwrap_or("unknown"),
                            o["rule"].as_str().unwrap_or("unknown")
                        )
                    })
                    .collect();
                extra_sections.push(EvidenceSection {
                    heading: "Detected credentials".into(),
                    lines,
                });
            }
            (
                "Credential use".to_owned(),
                DecisionSubject::SingleGrant {
                    actor: actor_ref.clone(),
                    target_label: host.to_owned(),
                    target_principal: None,
                    credential: Some(detection),
                    duration: String::new(),
                },
                true,
            )
        }
        "service_authorize" => {
            let service = action["service"].as_str().unwrap_or("service");
            let capability = action["capability"].as_str().unwrap_or("access");
            let service_title = service_display_name(service);
            let host = action["host"].as_str().unwrap_or("");
            let target_label = if host.is_empty() {
                service.to_owned()
            } else {
                format!("{service} ({host})")
            };
            let credential_options: Vec<&str> = view["options"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|opt| opt["status"] == "available")
                .filter_map(|opt| opt["id"].as_str()?.strip_prefix("credential:"))
                .collect();
            let (replacement, kept_note) = current_service_replacement(
                policy,
                actor_name,
                service,
                capability,
                &credential_options,
            );
            replaces = replacement;
            if let Some(note) = kept_note {
                extra_sections.push(EvidenceSection {
                    heading: "Existing service access".into(),
                    lines: vec![note],
                });
            }
            allows.push(human_capability_summary(policy, service, capability));
            if let Some(endpoints) = action["endpoints"].as_object()
                && !endpoints.is_empty()
            {
                let origins: Vec<String> = endpoints
                    .values()
                    .filter_map(|e| e["origin"].as_str().map(str::to_owned))
                    .collect();
                if !origins.is_empty() {
                    extra_sections.push(EvidenceSection {
                        heading: "Service endpoints".into(),
                        lines: origins,
                    });
                }
            }
            let credential = match credential_options.as_slice() {
                [single] => Some(format!("{single} (kept on host)")),
                [] => None,
                many => Some(format!("choose from: {}", many.join(", "))),
            };
            (
                format!("{service_title} access"),
                DecisionSubject::SingleGrant {
                    actor: actor_ref.clone(),
                    target_label,
                    target_principal: None,
                    credential,
                    duration: String::new(),
                },
                true,
            )
        }
        "gateway_route" => {
            let service = action["service"].as_str().unwrap_or("service");
            let raw_method = action["method"]
                .as_str()
                .or_else(|| view["authority"]["method"].as_str())
                .unwrap_or("POST");
            let method = if for_explanation {
                explanation_method(raw_method)
            } else {
                raw_method
            };
            let raw_path = action["path"].as_str().unwrap_or("/");
            let display_path = if for_explanation {
                "[selected exact request path; value omitted]"
            } else {
                raw_path
            };
            let service_title = service_display_name(service);
            let target_label = if for_explanation {
                action["host"]
                    .as_str()
                    .map(|h| format!("{service} ({h})"))
                    .unwrap_or_else(|| service.to_owned())
            } else {
                action["github_repository"]
                    .as_str()
                    .map(|repo| format!("{service} ({repo})"))
                    .unwrap_or_else(|| {
                        action["host"]
                            .as_str()
                            .map(|h| format!("{service} ({h})"))
                            .unwrap_or_else(|| service.to_owned())
                    })
            };
            if !for_explanation
                && let Some(git_line) = format_git_action(service, method, display_path, action)
            {
                allows.push(git_line);
            } else {
                allows.push(format!("{method} {display_path} on {service_title}"));
            }
            let mut direct_effects = Vec::new();
            if let Some(direct_rows) = view["assessment"]["model"]["direct"].as_array() {
                for row in direct_rows {
                    if row["permission"]["proposed"] == true {
                        if let Some(effects) = row["possible_effects"].as_array() {
                            for eff in effects.iter().filter_map(Value::as_str) {
                                if !direct_effects.iter().any(|seen| seen == eff) {
                                    direct_effects.push(eff.to_owned());
                                }
                            }
                        }
                        if let Some(unresolved) = row["unresolved_conditions"].as_array() {
                            for cond in unresolved.iter().filter_map(Value::as_str) {
                                analysis_complete = false;
                                push_unique_gap(
                                    &mut gaps,
                                    AssessmentGap {
                                        kind: GapKind::Other,
                                        message: cond.to_owned(),
                                    },
                                );
                            }
                        }
                    }
                }
            }
            if let Some(unresolved) = view["assessment"]["unresolved_conditions"].as_array() {
                for cond in unresolved.iter().filter_map(Value::as_str) {
                    analysis_complete = false;
                    push_unique_gap(
                        &mut gaps,
                        AssessmentGap {
                            kind: GapKind::Other,
                            message: cond.to_owned(),
                        },
                    );
                }
            }
            if !direct_effects.is_empty() {
                let effects_line = format!("Direct effects: {}", direct_effects.join(", "));
                allows.push(effects_line.clone());
                extra_sections.push(EvidenceSection {
                    heading: "Assessed effects".into(),
                    lines: vec![effects_line],
                });
            }
            if let Some(rules) = view["assessment"]["model"]["rules"].as_object() {
                for (rule_id, rule) in rules {
                    if matches!(rule["status"].as_str(), Some("match" | "unresolved"))
                        && let Some(consequence) = rule["consequence"].as_str()
                    {
                        consequences.push(ComposedConsequence {
                            headline: consequence.to_owned(),
                            detail: None,
                            chain: vec![actor_name.to_owned(), rule_id.clone()],
                            rule_id: Some(rule_id.clone()),
                        });
                    }
                }
            }
            if let Some(alternatives) = view["assessment"]["alternatives"].as_array() {
                let mut alt_lines = Vec::new();
                for alt in alternatives {
                    if let Some(alt_id) = alt["id"].as_str().filter(|s| !s.is_empty()) {
                        let summary = alt["summary"]
                            .as_str()
                            .or_else(|| alt["description"].as_str())
                            .filter(|s| !s.is_empty());
                        let line = match summary {
                            Some(desc) => format!("{alt_id}: {desc}"),
                            None => alt_id.to_owned(),
                        };
                        consequences.push(ComposedConsequence {
                            headline: format!("Safer alternative: {line}"),
                            detail: None,
                            chain: Vec::new(),
                            rule_id: None,
                        });
                        alt_lines.push(line);
                    }
                }
                if !alt_lines.is_empty() {
                    extra_sections.push(EvidenceSection {
                        heading: "Safer alternatives".into(),
                        lines: alt_lines,
                    });
                }
            }
            let credential = action["credential"]
                .as_str()
                .filter(|c| !c.is_empty())
                .map(|c| format!("{c} (kept on host)"));
            extra_sections.push(EvidenceSection {
                heading: "Exact route".into(),
                lines: vec![
                    format!(
                        "Service: {service} (capability {})",
                        action["capability"].as_str().unwrap_or("unknown")
                    ),
                    format!("Request: {method} {display_path}"),
                ],
            });
            (
                format!("{service_title} action"),
                DecisionSubject::SingleGrant {
                    actor: actor_ref.clone(),
                    target_label,
                    target_principal: None,
                    credential,
                    duration: String::new(),
                },
                true,
            )
        }
        "contract_binding" => {
            let service = action["service"].as_str().unwrap_or("service");
            let capability = action["capability"].as_str().unwrap_or("capability");
            let service_title = service_display_name(service);
            let bindings = action["bindings"]
                .as_object()
                .map(|obj| {
                    obj.iter()
                        .map(|(k, v)| {
                            if for_explanation {
                                format!("{k}=[omitted]")
                            } else {
                                format!(
                                    "{k}={}",
                                    v.as_str()
                                        .map(str::to_owned)
                                        .unwrap_or_else(|| v.to_string())
                                )
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            let ops = action["grantable_operations"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            let bind_creds: Vec<&str> = view["options"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|opt| opt["status"] == "available")
                .filter_map(|opt| opt["id"].as_str()?.strip_prefix("bind_credential:"))
                .collect();
            let persistent_authorizes =
                view["options"].as_array().into_iter().flatten().any(|opt| {
                    opt["id"] == "persistent"
                        && opt["status"] == "available"
                        && opt["parameters"]["authorize_capability"] == true
                });
            let persistent_cred = view["options"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|opt| opt["id"] == "persistent" && opt["status"] == "available")
                .and_then(|opt| opt["parameters"]["credential"].as_str())
                .filter(|c| !c.is_empty());
            let authorizes = persistent_authorizes || !bind_creds.is_empty();
            let verb = if authorizes {
                "Bind and authorize"
            } else {
                "Bind"
            };
            allows.push(format!(
                "{verb} {service_title}/{capability} scope ({bindings}){}",
                if ops.is_empty() {
                    String::new()
                } else {
                    format!(" for {ops}")
                }
            ));
            let existing_caps: Vec<String> = policy
                .gateway()
                .map(|gateway| gateway.agent_authorized_capabilities(actor_name, service))
                .unwrap_or_default()
                .into_iter()
                .map(|cap| capability_human_label(&cap))
                .collect();
            if persistent_authorizes && !existing_caps.is_empty() {
                extra_sections.push(EvidenceSection {
                    heading: "Existing service access".into(),
                    lines: vec![format!(
                        "Keeps existing {service_title} access: {}",
                        existing_caps.join(", ")
                    )],
                });
            }
            let credential = if !bind_creds.is_empty() {
                match bind_creds.as_slice() {
                    [single] => Some(format!("{single} (kept on host)")),
                    many => Some(format!("choose from: {}", many.join(", "))),
                }
            } else {
                persistent_cred.map(|c| format!("{c} (kept on host)"))
            };
            (
                if authorizes {
                    format!("{service_title} access and scope")
                } else {
                    format!("{service_title} scope")
                },
                DecisionSubject::SingleGrant {
                    actor: actor_ref.clone(),
                    target_label: format!("{service}/{capability}"),
                    target_principal: None,
                    credential,
                    duration: String::new(),
                },
                true,
            )
        }
        "host_operation" => {
            let binding_name = action["host_binding"].as_str().unwrap_or("");
            let expected_binding_rev = action["binding_revision"].as_str();
            let raw_live_binding = (!binding_name.is_empty())
                .then(|| policy.host_bindings().ok()?.remove(binding_name))
                .flatten();
            let live_binding = raw_live_binding.filter(|b| {
                expected_binding_rev.is_some_and(|rev| crate::host_execution::revision(b) == rev)
            });
            let target = live_binding
                .as_ref()
                .map(|b| b.target.target_id.as_str())
                .or_else(|| action["task_action"]["action"]["target"].as_str())
                .or_else(|| (!binding_name.is_empty()).then_some(binding_name))
                .unwrap_or("host target")
                .to_owned();
            let op = action["capability"].as_str().unwrap_or("operation");
            let format_unix_expiry = |secs: i64| {
                super::policy_diff::format_timestamp_ms(secs.saturating_mul(1000))
                    .map(|exp| format!("until {}", format_utc_minute(&exp)))
            };
            let duration = action["task_action"]["constraints"]["expiry"]
                .as_str()
                .map(|exp| format!("until {}", format_utc_minute(exp)))
                .or_else(|| {
                    action["task_action"]["constraints"]["expiry"]
                        .as_i64()
                        .and_then(format_unix_expiry)
                })
                .or_else(|| {
                    action["request"]["expires_at"]
                        .as_i64()
                        .and_then(format_unix_expiry)
                })
                .unwrap_or_else(|| "single invocation".into());

            let live_op = live_binding
                .as_ref()
                .and_then(|b| b.target.package.operations.get(op));
            let mut target_principal = None;
            let mut tier2_lines = vec![format!("Binding: {binding_name} -> target {target}")];

            if let Some(op_def) = live_op {
                let exec = super::policy_diff::sanitize_line(&op_def.execution.executable);
                let principal =
                    super::policy_diff::sanitize_line(&op_def.execution.identity.principal);
                if !principal.is_empty() {
                    target_principal = Some(PrincipalRef::local(principal.clone(), "", ""));
                    allows.push(format!(
                        "Run host operation \"{op}\" on {target} as {principal} ({exec})"
                    ));
                } else {
                    allows.push(format!("Run host operation \"{op}\" on {target} ({exec})"));
                }
                tier2_lines.push(format!("Executable: {exec}"));
                let fs_val =
                    serde_json::to_value(&op_def.execution.filesystem).unwrap_or(Value::Null);
                let net_val =
                    serde_json::to_value(&op_def.execution.network).unwrap_or(Value::Null);
                let broader_vals: Vec<String> = op_def
                    .execution
                    .broader
                    .iter()
                    .filter_map(|b| serde_json::to_value(b).ok()?.as_str().map(str::to_owned))
                    .collect();
                let broader_refs: Vec<&str> = broader_vals.iter().map(String::as_str).collect();
                let caps_val = live_binding
                    .as_ref()
                    .and_then(|b| serde_json::to_value(&b.target_platform_capabilities).ok());

                let files = super::host::summarize_files(&fs_val, &broader_refs);
                allows.push(files.tier1_line);
                tier2_lines.extend(files.tier2_lines);

                let net =
                    super::host::summarize_network(&net_val, &broader_refs, caps_val.as_ref());
                allows.push(net.tier1_line);
                tier2_lines.extend(net.tier2_lines);

                let del_val = serde_json::to_value(&op_def.execution.delegated_services)
                    .unwrap_or(Value::Null);
                let (extra_t1, extra_t2) =
                    super::host::summarize_broader_and_delegated(&broader_refs, &del_val);
                allows.extend(extra_t1);
                tier2_lines.extend(extra_t2);

                if files.has_writes {
                    allows.push(
                        "Persistence: file changes persist after invocation; expiry does not stop admitted jobs"
                            .into(),
                    );
                }
                if net.has_listener {
                    let channel = match live_binding.as_ref().map(|b| &b.endpoint) {
                        Some(crate::host_execution::gateway::Endpoint::Https { .. }) => {
                            "control-channel TLS"
                        }
                        Some(crate::host_execution::gateway::Endpoint::Unix { .. }) => {
                            "control-channel Unix socket"
                        }
                        None => "control-channel transport",
                    };
                    push_unique_gap(
                        &mut gaps,
                        AssessmentGap {
                            kind: GapKind::Other,
                            message: format!(
                                "Host binding {binding_name} ({target}): {channel} authenticates executor, not the application service"
                            ),
                        },
                    );
                }
                let res = &op_def.execution.resources;
                tier2_lines.push(format!(
                    "Resource bounds: timeout {}s, output cap {} bytes, memory cap {} bytes, max processes {}",
                    res.timeout_seconds, res.output_bytes, res.memory_bytes, res.processes
                ));
            } else {
                allows.push(format!("Run host operation \"{op}\" on {target}"));
                if let Some(net) = action["network_review"].as_str() {
                    allows.push(format!(
                        "Network: {}",
                        super::policy_diff::sanitize_line(net)
                    ));
                }
                analysis_complete = false;
                push_unique_gap(
                    &mut gaps,
                    AssessmentGap {
                        kind: GapKind::Other,
                        message: format!(
                            "Matching host binding revision for \"{binding_name}\" is not currently loaded; exact executable, file, and network ceilings could not be verified."
                        ),
                    },
                );
            }

            if let Some(resource_id) = action["task_action"]["action"]["invocation"]["resource_id"]
                .as_str()
                .or_else(|| action["request"]["action"]["invocation"]["resource_id"].as_str())
                .filter(|s| !s.is_empty())
            {
                let clean = super::policy_diff::sanitize_line(resource_id);
                allows.push(format!("Resource: {clean}"));
                tier2_lines.push(format!("Resource ID: {clean}"));
            }

            let invocation_args = action["task_action"]["action"]["invocation"]["arguments"]
                .as_object()
                .or_else(|| action["request"]["action"]["invocation"]["arguments"].as_object());
            if !for_explanation
                && let Some(args) = invocation_args
                && !args.is_empty()
            {
                let mut pairs: Vec<String> = args
                    .iter()
                    .map(|(k, v)| {
                        let k_clean = super::policy_diff::sanitize_line(k);
                        let v_clean = match v {
                            Value::String(s) => super::policy_diff::sanitize_line(s),
                            Value::Bool(b) => if *b { "true" } else { "false" }.into(),
                            Value::Number(n) => n.to_string(),
                            Value::Null => "none".into(),
                            other => super::policy_diff::sanitize_line(&other.to_string()),
                        };
                        format!("{k_clean}={v_clean}")
                    })
                    .collect();
                pairs.sort();
                let joined = pairs.join(", ");
                tier2_lines.push(format!("Arguments: {joined}"));
                allows.push(format!("Arguments: {joined}"));
            }

            extra_sections.push(EvidenceSection {
                heading: "Host execution details".into(),
                lines: tier2_lines,
            });
            (
                "Run code on host".to_owned(),
                DecisionSubject::SingleGrant {
                    actor: actor_ref.clone(),
                    target_label: target,
                    target_principal,
                    credential: None,
                    duration,
                },
                true,
            )
        }
        "operator_action" => {
            let action_id = action["action_id"].as_str().unwrap_or("");
            let ttl = action["parameters"]["ttl_seconds"]
                .as_u64()
                .map(format_ttl_human)
                .unwrap_or_else(|| "bounded session".into());
            let (title, target_label) = if action_id == crate::operator_actions::WEB_PRESENT {
                let port = action["parameters"]["guest_port"]
                    .as_u64()
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "unknown".into());
                let audience = action["parameters"]["audience"].as_str().unwrap_or("local");
                allows.push(format!("Publish guest port {port} to {audience} for {ttl}"));
                (
                    "Publish agent web port".to_owned(),
                    format!("port {port} ({audience})"),
                )
            } else if crate::operator_actions::diagnostic_action(&action["action_id"]) {
                let summary = view["summary"].as_str().unwrap_or("Run host diagnostic");
                allows.push(summary.to_owned());
                (
                    "Host diagnostic".to_owned(),
                    view["approval"]["target"]
                        .as_str()
                        .unwrap_or("SafeYOLO host")
                        .to_owned(),
                )
            } else {
                allows.push(format!("Present {actor_name}'s desktop for {ttl}"));
                ("Present agent desktop".to_owned(), actor_name.to_owned())
            };
            (
                title,
                DecisionSubject::SingleGrant {
                    actor: actor_ref.clone(),
                    target_label,
                    target_principal: None,
                    credential: None,
                    duration: ttl,
                },
                false,
            )
        }
        "diagnostic_disclosure" => {
            let (diag_allows, subjects, history_range, duration) = build_diagnostic_allows(view);
            allows.extend(diag_allows);
            (
                "Diagnostic access".to_owned(),
                DecisionSubject::DiagnosticDisclosure {
                    reader: actor_ref.clone(),
                    subjects,
                    history_range,
                    duration,
                    narrowable: true,
                },
                false,
            )
        }
        "coord_access" | "coord_collaboration" => {
            let room = action["room_name"]
                .as_str()
                .or_else(|| action["room_id"].as_str())
                .unwrap_or("room")
                .to_owned();
            let participants: Vec<PrincipalRef> = action["participants"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|p| {
                    let name = p["name"]
                        .as_str()
                        .or_else(|| p.as_str())
                        .unwrap_or("participant");
                    PrincipalRef::local(name, p["agent_id"].as_str().unwrap_or(""), "")
                })
                .collect();
            let perms = action["permissions"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_else(|| "receive, send".into());
            allows.push(format!("Join Coord room \"{room}\" with rights: {perms}"));
            let duration = view["authority"]["expires_at"]
                .as_str()
                .map(|exp| format!("until {}", format_utc_minute(exp)))
                .unwrap_or_else(|| "current approval lifetime".into());
            (
                "Coord room access".to_owned(),
                DecisionSubject::MultiParticipant {
                    room,
                    participants,
                    duration,
                },
                kind == "coord_access",
            )
        }
        "policy_change"
            if view["assessment"].is_object()
                && view["assessment"]["availability"] != "unavailable" =>
        {
            let mut record = super::policy_diff::assess_policy_assessment_record(
                &view["assessment"],
                "Policy change",
                Some(status.clone()),
            );
            record.decision_id = view["authority_digest"]
                .as_str()
                .unwrap_or(approval_id)
                .to_owned();
            if view["observed_policy_state"]["saved_matches_active"] == false {
                record.analysis_complete = false;
                push_unique_gap(
                    &mut record.gaps,
                    AssessmentGap {
                        kind: GapKind::Other,
                        message: "Saved policy.toml differs from the running proxy policy.".into(),
                    },
                );
            }
            let stale_inputs = view["reviewed_inputs_match_current"] == false
                || matches!(status, DecisionStatus::Stale { .. });
            if stale_inputs {
                record.analysis_complete = false;
                push_unique_gap(
                    &mut record.gaps,
                    AssessmentGap {
                        kind: GapKind::Other,
                        message: "Policy, adopted inputs, or grants changed since this candidate was submitted; a fresh candidate is required.".into(),
                    },
                );
                for section in &mut record.evidence.extra_sections {
                    if section.heading == "Assessment state" {
                        for line in &mut section.lines {
                            if let Some(rest) = line.strip_prefix("Base matches active policy: ") {
                                *line = format!("Base matched active policy at submission: {rest}");
                            } else if let Some(rest) =
                                line.strip_prefix("Base matches saved policy: ")
                            {
                                *line = format!("Base matched saved policy at submission: {rest}");
                            }
                        }
                    }
                }
            }
            let mut id_lines = vec![format!("Approval ID: {approval_id}")];
            if let Some(req_id) = view["request_id"].as_str()
                && req_id != approval_id
            {
                id_lines.push(format!("Request ID: {req_id}"));
            }
            if let Some(digest) = view["authority_digest"].as_str() {
                id_lines.push(format!("Authority digest: {digest}"));
            }
            if !actor_id.is_empty() {
                id_lines.push(format!("Agent: {actor_name} ({actor_id})"));
            }
            if let Some(created) = view["created_at"].as_str() {
                id_lines.push(format!("Requested at: {}", format_utc_minute(created)));
            }
            if let Some(saved_matches) =
                view["observed_policy_state"]["saved_matches_active"].as_bool()
            {
                id_lines.push(format!(
                    "Saved policy matches active policy: {}",
                    if saved_matches { "yes" } else { "no" }
                ));
            }
            if let Some(matches_current) = view["reviewed_inputs_match_current"].as_bool() {
                id_lines.push(format!(
                    "Reviewed inputs match current policy: {}",
                    if matches_current { "yes" } else { "no" }
                ));
            }
            record.evidence.extra_sections.insert(
                0,
                EvidenceSection {
                    heading: "Request".into(),
                    lines: id_lines,
                },
            );
            if matches!(
                record.status,
                DecisionStatus::Pending | DecisionStatus::Challenged
            ) {
                record.options = view["options"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|opt| opt["status"] == "available")
                    .filter(|opt| !matches!(opt["id"].as_str(), Some("run" | "delegated_once")))
                    .map(|opt| {
                        let id = opt["id"].as_str().unwrap_or("approve").to_owned();
                        let label = opt["effect"].as_str().unwrap_or(&id).to_owned();
                        DecisionOption {
                            key: "a".into(),
                            label,
                            id,
                            extra_scope_note: None,
                        }
                    })
                    .collect();
            }
            record.untrusted_context = if for_explanation {
                None
            } else {
                extract_untrusted_context(view, actor_name).or(record.untrusted_context)
            };
            record.acknowledgment = json!({
                "approval_id": approval_id,
                "authority_digest": view["authority_digest"],
                "assessment_id": view["assessment"]["assessment_id"],
                "candidate_revision": view["assessment"]["candidate_revision"],
            });
            return record;
        }
        "policy_change" | "policy_snapshot" => {
            let summary = view["effect"]
                .as_str()
                .or_else(|| view["summary"].as_str())
                .unwrap_or("Adopt policy change");
            allows.push(summary.to_owned());
            let exact_diff_available = view["assessment"]["exact_diff"]["before"].is_string()
                && view["assessment"]["exact_diff"]["after"].is_string();
            if kind == "policy_change" && !view["assessment"].is_object() {
                analysis_complete = false;
                push_unique_gap(
                    &mut gaps,
                    AssessmentGap {
                        kind: GapKind::Other,
                        message: "Retained policy assessment and diff are unavailable.".into(),
                    },
                );
            }
            (
                if kind == "policy_snapshot" {
                    "Policy snapshot".to_owned()
                } else {
                    "Policy change".to_owned()
                },
                DecisionSubject::PolicyDiff {
                    changed_sections: vec![kind.replace('_', " ")],
                    exact_diff_available,
                },
                false,
            )
        }
        _ => {
            let effect = if for_explanation {
                "Approve requested action"
            } else {
                view["effect"]
                    .as_str()
                    .or_else(|| view["summary"].as_str())
                    .unwrap_or("Approve requested action")
            };
            allows.push(effect.to_owned());
            (
                kind.replace('_', " "),
                DecisionSubject::SingleGrant {
                    actor: actor_ref.clone(),
                    target_label: if for_explanation {
                        "target".to_owned()
                    } else {
                        view["approval"]["target"]
                            .as_str()
                            .unwrap_or("target")
                            .to_owned()
                    },
                    target_principal: None,
                    credential: None,
                    duration: String::new(),
                },
                false,
            )
        }
    };

    if view["assessment"]["availability"] == "unavailable" {
        analysis_complete = false;
        let msg = view["assessment"]["message"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("Current assessment is unavailable.")
            .to_owned();
        push_unique_gap(
            &mut gaps,
            AssessmentGap {
                kind: GapKind::Other,
                message: msg,
            },
        );
    }

    if check_reverse_impact {
        collect_reverse_standing_grant_impact(
            policy,
            &local_instance_id,
            actor_name,
            actor_id,
            action,
            for_explanation,
            &mut consequences,
            &mut new_chains,
            &mut gaps,
            &mut analysis_complete,
        );
    }

    if let Some(binding_val) = view["result"].get("work_binding")
        && let Ok(binding) =
            serde_json::from_value::<crate::coord_rooms::work::WorkBinding>(binding_val.clone())
    {
        if let DecisionSubject::SingleGrant { duration, .. } = &mut subject {
            *duration = format!("While work {} is active", binding.short_label());
        }
        extra_sections.push(EvidenceSection {
            heading: "Bound Coord work".into(),
            lines: vec![
                format!("Work ID: {}", binding.work_id),
                format!("Room ID: {}", binding.room_id),
                format!("Claim generation: {}", binding.claim_generation),
            ],
        });
    }
    if let Some(items) = view["active_work"].as_array()
        && !items.is_empty()
    {
        let mut work_lines = Vec::new();
        for item in items {
            let short = item["short_label"].as_str().unwrap_or("");
            let wid = item["work_id"].as_str().unwrap_or("");
            let rid = item["room_id"].as_str().unwrap_or("");
            let state = item["state"].as_str().unwrap_or("");
            let title = item["title"].as_str().unwrap_or("");
            work_lines.push(format!("{short} ({state}) {title}"));
            work_lines.push(format!("  Work ID: {wid}  Room: {rid}"));
        }
        extra_sections.push(EvidenceSection {
            heading: "Active Coord work".into(),
            lines: work_lines,
        });
    }

    // Build Tier-2 evidence cleanly without raw JSON trees.
    let mut id_lines = vec![format!("Approval ID: {approval_id}")];
    if let Some(req_id) = view["request_id"].as_str()
        && req_id != approval_id
    {
        id_lines.push(format!("Request ID: {req_id}"));
    }
    if let Some(digest) = view["authority_digest"].as_str() {
        id_lines.push(format!("Authority digest: {digest}"));
    }
    if !actor_id.is_empty() {
        id_lines.push(format!("Agent: {actor_name} ({actor_id})"));
    }
    if let Some(created) = view["created_at"].as_str() {
        id_lines.push(format!("Requested at: {}", format_utc_minute(created)));
    }
    extra_sections.insert(
        0,
        EvidenceSection {
            heading: "Request".into(),
            lines: id_lines,
        },
    );

    let known_kind = matches!(
        kind,
        "network_allow"
            | "credential_allow"
            | "service_authorize"
            | "gateway_route"
            | "contract_binding"
            | "host_operation"
            | "operator_action"
            | "coord_collaboration"
            | "coord_access"
            | "policy_change"
            | "diagnostic_disclosure"
    );
    let options: Vec<DecisionOption> = if matches!(
        status,
        DecisionStatus::Pending | DecisionStatus::Challenged
    ) {
        view["options"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|opt| opt["status"] == "available")
                .filter(|opt| !matches!(opt["id"].as_str(), Some("run" | "delegated_once")))
                .map(|opt| {
                    let id = opt["id"].as_str().unwrap_or("approve").to_owned();
                    let extra_scope_note = None;
                    let label = if for_explanation && kind == "gateway_route" {
                        match id.as_str() {
                            "once" => "Allow this exact request path once".to_owned(),
                            "session" => {
                                "Allow this exact request path for this session".to_owned()
                            }
                            "remembered" => "Allow this exact request path".to_owned(),
                            _ => id.clone(),
                        }
                    } else if for_explanation && kind == "contract_binding" {
                        if id.starts_with("bind_credential:") {
                            "Bind selected contract scope and authorize capability with selected credential"
                                .to_owned()
                        } else if opt["parameters"]["authorize_capability"] == true {
                            "Bind selected contract scope and authorize capability".to_owned()
                        } else if id == "bind_only" {
                            "Bind selected contract scope only (without authorizing capability)"
                                .to_owned()
                        } else {
                            "Bind selected contract scope".to_owned()
                        }
                    } else if for_explanation && !known_kind {
                        "Unknown grant meaning.".to_owned()
                    } else {
                        opt["effect"].as_str().unwrap_or(&id).to_owned()
                    };
                    DecisionOption {
                        key: if id == "once" { "1" } else { "a" }.into(),
                        label,
                        id,
                        extra_scope_note,
                    }
                })
                .collect()
    } else {
        Vec::new()
    };

    let decision_id = view["authority_digest"]
        .as_str()
        .unwrap_or(approval_id)
        .to_owned();

    let before_summary = replaces
        .clone()
        .unwrap_or_else(|| "Not currently granted".into());
    let after_summary = allows.first().cloned().unwrap_or_else(|| title.clone());
    let evaluated_at_rfc3339 = view["created_at"]
        .as_str()
        .map(str::to_owned)
        .or_else(|| {
            view["created_at"]
                .as_i64()
                .and_then(|secs| time::OffsetDateTime::from_unix_timestamp(secs).ok())
                .and_then(|dt| {
                    dt.format(&time::format_description::well_known::Rfc3339)
                        .ok()
                })
        })
        .unwrap_or_else(now_rfc3339);

    DecisionRecord {
        decision_id,
        model_version: MODEL_VERSION.to_owned(),
        evaluated_at_rfc3339,
        status,
        title,
        subject,
        allows,
        replaces,
        consequences,
        conflicts,
        gaps,
        analysis_complete,
        options,
        untrusted_context: if for_explanation {
            None
        } else {
            extract_untrusted_context(view, actor_name)
        },
        acknowledgment: json!({
            "approval_id": approval_id,
            "authority_digest": view["authority_digest"],
        }),
        evidence: DecisionEvidence {
            instance_display: None,
            instance_id: (!local_instance_id.is_empty()).then_some(local_instance_id),
            before_summary,
            after_summary,
            after_lines: Vec::new(),
            new_chains,
            unchanged_summary: None,
            owner_coverage: Vec::new(),
            extra_sections,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_authorize_surfaces_reverse_standing_grant_and_effect_composition() {
        let dir = tempfile::tempdir().unwrap();
        let github_yaml = include_str!("../../../cli/src/safeyolo/services/github.yaml");
        let registry = std::sync::Arc::new(
            crate::services::Registry::from_sources(
                &[("github.yaml".into(), github_yaml.into())],
                &[],
            )
            .unwrap(),
        );
        let mut support: crate::policy::support::Grant = serde_json::from_value(json!({
            "instance_id": "test-instance",
            "support": {"name": "codey", "agent_id": "ag-11111111111111111111111111111111"},
            "targets": [{"name": "dron", "agent_id": "ag-22222222222222222222222222222222"}],
            "guest_admin": true,
            "guest_logs": [],
            "lifecycle": [],
            "expires_at": null,
            "acknowledgment": null
        }))
        .unwrap();
        support.acknowledgment = Some(support.revision());
        let support_json = serde_json::to_string(&support).unwrap();
        let policy_path = dir.path().join("policy.toml");
        let source = format!(
            r#"
[hosts."*"]
egress = "deny"
[hosts."api.github.com"]
egress = "allow"
service = "github"

[agents.codey]
agent_id = "ag-11111111111111111111111111111111"
[agents.codey.services.github]
capability = "publish_checks"
token = "gh-pat"
[[agents.codey.contract_bindings]]
binding_id = "b-checks"
service = "github"
capability = "publish_checks"
template = "github.publish_checks.v1"
grantable_operations = ["create_check"]
[agents.codey.contract_bindings.bound_values]
owner = "craigbalding"
repository = "safeyolo"
check_name = "SafeYolo CI"

[agents.dron]
agent_id = "ag-22222222222222222222222222222222"
[agents.dron.services.github]
capability = "read"
token = "gh-pat"

[support_grants]
"codey-dron" = {support_json:?}
"#
        );
        let policy =
            Policy::native_source(&source, &policy_path, Some(registry), 1_700_000_000_000.0)
                .unwrap();

        let view = json!({
            "approval_id": "apr-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "request_id": "req-1",
            "authority_digest": "digest-1",
            "status": "pending",
            "agent": "dron",
            "created_at": "2026-12-31T10:00:00Z",
            "action": {
                "kind": "service_authorize",
                "agent": "dron",
                "agent_id": "ag-22222222222222222222222222222222",
                "service": "github",
                "capability": "publish_candidate",
                "github_repository": "craigbalding/safeyolo",
                "host": "api.github.com",
            },
            "options": [
                {"id": "credential:github-pat", "status": "available", "effect": "Authorize dron"}
            ],
            "untrusted_reason_text": "Open candidate PR for issue #2258",
        });

        let record = assess_approval_record(&policy, &view);
        assert_eq!(record.title, "GitHub access");
        assert!(
            record
                .replaces
                .as_deref()
                .unwrap_or("")
                .contains("dron's current GitHub access")
        );
        assert!(
            record
                .consequences
                .iter()
                .any(|c| c.headline.contains("codey also gets this access")
                    && c.headline.contains("full VM control over dron")),
            "expected reverse standing-grant impact, got: {:?}",
            record.consequences
        );
        assert!(
            record.consequences.iter().any(|c| c.rule_id.as_deref()
                == Some("self_checked_pull_request")
                && c.headline.contains("Combined with codey's existing access")),
            "expected cross-principal GitHub effect composition, got: {:?}",
            record.consequences
        );
        assert_eq!(
            record.untrusted_context.as_ref().map(|u| u.text.as_str()),
            Some("Open candidate PR for issue #2258")
        );
    }

    #[test]
    fn expired_approval_projects_read_only_without_options() {
        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("policy.toml");
        std::fs::write(&policy_path, "[hosts]\n\"*\" = { egress = \"deny\" }\n").unwrap();
        let policy = Policy::from_native_path(&policy_path).unwrap();
        let view = json!({
            "approval_id": "apr-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "status": "expired",
            "agent": "worker",
            "expires_at": "2026-11-29T03:29:00Z",
            "action": {
                "kind": "network_allow",
                "agent": "worker",
                "agent_id": "ag-33333333333333333333333333333333",
                "host": "example.com",
                "port": 443,
            },
            "options": [
                {"id": "persistent", "status": "available", "effect": "Allow"}
            ],
        });
        let record = assess_approval_record(&policy, &view);
        assert_eq!(
            record.status,
            DecisionStatus::Expired {
                ended_at: "2026-11-29 03:29 UTC".into()
            }
        );
        assert!(record.options.is_empty());
    }

    #[test]
    fn explanation_record_redacts_contract_values_custom_methods_and_fallback_effects() {
        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("policy.toml");
        std::fs::write(&policy_path, "[hosts]\n\"*\" = { egress = \"deny\" }\n").unwrap();
        let policy = Policy::from_native_path(&policy_path).unwrap();

        let binding_view = json!({
            "approval_id": "apr-cccccccccccccccccccccccccccccccc",
            "status": "pending",
            "agent": "worker",
            "action": {
                "kind": "contract_binding",
                "agent": "worker",
                "agent_id": "ag-33333333333333333333333333333333",
                "service": "github",
                "capability": "publish_candidate",
                "bindings": {"owner": "secret-org-val", "repository": "secret-repo-val"},
                "grantable_operations": ["publish_candidate"],
            },
            "options": [
                {"id": "persistent", "status": "available", "effect": "Bind secret-org-val/secret-repo-val"}
            ],
            "untrusted_reason_text": "secret-reason-val",
        });
        let explained = assess_approval_explanation_record(&policy, &binding_view);
        let serialized = serde_json::to_string(&explained).unwrap();
        assert!(!serialized.contains("secret-org-val"), "{serialized}");
        assert!(!serialized.contains("secret-repo-val"), "{serialized}");
        assert!(!serialized.contains("secret-reason-val"), "{serialized}");

        let route_view = json!({
            "approval_id": "apr-dddddddddddddddddddddddddddddddd",
            "status": "pending",
            "agent": "worker",
            "action": {
                "kind": "gateway_route",
                "agent": "worker",
                "agent_id": "ag-33333333333333333333333333333333",
                "service": "github-git",
                "capability": "operate",
                "method": "SECRETVERB",
                "path": "/secret-owner/secret-repo.git/git-receive-pack",
                "github_repository": "secret-owner/secret-repo",
                "git_operation": "push",
            },
            "assessment": {
                "unresolved_conditions": ["Service model has unmodeled candidate route."]
            },
            "options": [
                {"id": "once", "status": "available", "effect": "Allow SECRETVERB /secret-owner/secret-repo"}
            ],
        });
        let explained_route = assess_approval_explanation_record(&policy, &route_view);
        let route_json = serde_json::to_string(&explained_route).unwrap();
        assert!(!route_json.contains("SECRETVERB"), "{route_json}");
        assert!(!route_json.contains("secret-owner"), "{route_json}");
        assert!(!route_json.contains("secret-repo"), "{route_json}");
        assert!(
            route_json.contains("[custom method omitted]"),
            "{route_json}"
        );
        assert!(!explained_route.analysis_complete);
        assert!(
            explained_route
                .gaps
                .iter()
                .any(|g| g.message.contains("unmodeled candidate route")),
            "{:?}",
            explained_route.gaps
        );

        let unknown_view = json!({
            "approval_id": "apr-ffffffffffffffffffffffffffffffff",
            "status": "pending",
            "agent": "worker",
            "approval": {"target": "secret-unknown-target"},
            "effect": "secret-unknown-effect",
            "action": {"kind": "future_unknown_kind", "agent": "worker"},
            "options": [
                {"id": "custom", "status": "available", "effect": "secret-option-effect"}
            ],
        });
        let explained_unknown = assess_approval_explanation_record(&policy, &unknown_view);
        let unknown_json = serde_json::to_string(&explained_unknown).unwrap();
        assert!(
            !unknown_json.contains("secret-unknown-target"),
            "{unknown_json}"
        );
        assert!(
            !unknown_json.contains("secret-unknown-effect"),
            "{unknown_json}"
        );
        assert!(
            !unknown_json.contains("secret-option-effect"),
            "{unknown_json}"
        );
        assert!(
            explained_unknown
                .options
                .iter()
                .all(|o| o.label == "Unknown grant meaning."),
            "{:?}",
            explained_unknown.options
        );

        // Composed contract_binding on github.yaml: must surface self_checked_pull_request
        // without leaking raw owner/repository values on /explain.
        let github_yaml = include_str!("../../../cli/src/safeyolo/services/github.yaml");
        let registry = std::sync::Arc::new(
            crate::services::Registry::from_sources(
                &[("github.yaml".into(), github_yaml.into())],
                &[],
            )
            .unwrap(),
        );
        let composed_source = r#"
[hosts."*"]
egress = "deny"
[hosts."api.github.com"]
egress = "allow"
service = "github"

[agents.worker]
agent_id = "ag-33333333333333333333333333333333"

[agents.worker.services.github]
capability = "publish_checks"
token = "github-pat"
account = "agent"

[[agents.worker.contract_bindings]]
binding_id = "cbs_existing_checks"
service = "github"
capability = "publish_checks"
template = "github.publish_checks.v1"
grantable_operations = ["create_check"]
[agents.worker.contract_bindings.bound_values]
owner = "secret-org-val"
repository = "secret-repo-val"
check_name = "SafeYolo CI"
"#;
        let composed_policy = Policy::native_source(
            composed_source,
            &policy_path,
            Some(registry),
            1_700_000_000_000.0,
        )
        .unwrap();
        let composed_explained =
            assess_approval_explanation_record(&composed_policy, &binding_view);
        let composed_json = serde_json::to_string(&composed_explained).unwrap();
        assert!(
            composed_explained
                .consequences
                .iter()
                .any(|c| c.rule_id.as_deref() == Some("self_checked_pull_request")),
            "expected self_checked_pull_request consequence, got: {:?}",
            composed_explained.consequences
        );
        assert!(
            !composed_json.contains("secret-org-val"),
            "raw owner leaked into composed /explain: {composed_json}"
        );
        assert!(
            !composed_json.contains("secret-repo-val"),
            "raw repository leaked into composed /explain: {composed_json}"
        );
    }

    #[test]
    fn remote_supporter_displays_as_name_at_host_and_marks_analysis_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        let github_yaml = include_str!("../../../cli/src/safeyolo/services/github.yaml");
        let registry = std::sync::Arc::new(
            crate::services::Registry::from_sources(
                &[("github.yaml".into(), github_yaml.into())],
                &[],
            )
            .unwrap(),
        );
        let mut support: crate::policy::support::Grant = serde_json::from_value(json!({
            "instance_id": "sy-local",
            "support_instance_id": "sy-remote-host",
            "support": {"name": "codey", "agent_id": "ag-11111111111111111111111111111111"},
            "targets": [{"name": "dron", "agent_id": "ag-22222222222222222222222222222222"}],
            "guest_admin": true,
            "guest_logs": [],
            "lifecycle": [],
            "expires_at": null,
            "acknowledgment": null
        }))
        .unwrap();
        support.acknowledgment = Some(support.revision());
        let support_json = serde_json::to_string(&support).unwrap();
        let policy_path = dir.path().join("policy.toml");
        let source = format!(
            r#"
[hosts."*"]
egress = "deny"
[hosts."api.github.com"]
egress = "allow"
service = "github"

[agents.dron]
agent_id = "ag-22222222222222222222222222222222"

[support_grants]
"remote-codey-dron" = {support_json:?}
"#
        );
        let policy =
            Policy::native_source(&source, &policy_path, Some(registry), 1_700_000_000_000.0)
                .unwrap();
        let view = json!({
            "approval_id": "apr-eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            "status": "pending",
            "agent": "dron",
            "action": {
                "kind": "service_authorize",
                "agent": "dron",
                "agent_id": "ag-22222222222222222222222222222222",
                "service": "github",
                "capability": "publish_candidate",
                "host": "api.github.com",
            },
            "options": [{"id": "credential:github-pat", "status": "available", "effect": "Authorize dron"}],
        });
        let record = assess_approval_record(&policy, &view);
        assert!(
            record.consequences.iter().any(|c| c
                .headline
                .contains("codey@sy-remote-host also gets this access")),
            "expected remote supporter name@host, got: {:?}",
            record.consequences
        );
        assert!(!record.analysis_complete);
        assert!(
            record
                .gaps
                .iter()
                .any(|g| g.kind == GapKind::OwnerUnavailable),
            "expected RemoteOwnerUnavailable gap, got: {:?}",
            record.gaps
        );
    }

    #[test]
    fn policy_change_stale_and_explanation_and_missing_assessment_behave_honestly() {
        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("policy.toml");
        let policy = Policy::native_source(
            "[hosts.\"*\"]\negress = \"deny\"\n",
            &policy_path,
            None,
            1_700_000_000_000.0,
        )
        .unwrap();

        let stale_view = json!({
            "approval_id": "apr-11111111111111111111111111111111",
            "status": "stale",
            "agent": "worker",
            "untrusted_reason_text": "please approve immediately",
            "reviewed_inputs_match_current": false,
            "action": {"kind": "policy_change", "agent": "worker"},
            "assessment": {
                "assessment_id": "assess-1",
                "valid": true,
                "current_state": {
                    "base_matches_active": true,
                    "base_matches_saved": true,
                    "saved_matches_active": true,
                    "captured_inputs_match_active": true
                },
                "structural_changes": [
                    {"path": ["budget"], "change": "changed", "before": 40, "after": 60}
                ]
            }
        });
        let record = assess_approval_record(&policy, &stale_view);
        assert!(matches!(record.status, DecisionStatus::Stale { .. }));
        assert!(!record.analysis_complete);
        assert!(
            record
                .gaps
                .iter()
                .any(|g| g.message.contains("fresh candidate is required")),
            "{:?}",
            record.gaps
        );
        let state_section = record
            .evidence
            .extra_sections
            .iter()
            .find(|s| s.heading == "Assessment state")
            .unwrap();
        assert!(
            !state_section
                .lines
                .iter()
                .any(|l| l == "Base matches active policy: yes"),
            "stale approval must not claim base still matches active policy: {:?}",
            state_section.lines
        );

        let explained = assess_approval_explanation_record(&policy, &stale_view);
        assert!(explained.untrusted_context.is_none());

        let missing_view = json!({
            "approval_id": "apr-22222222222222222222222222222222",
            "status": "expired",
            "agent": "worker",
            "action": {"kind": "policy_change", "agent": "worker"}
        });
        let missing = assess_approval_record(&policy, &missing_view);
        assert!(!missing.analysis_complete);
        assert!(matches!(
            missing.subject,
            DecisionSubject::PolicyDiff {
                exact_diff_available: false,
                ..
            }
        ));
    }

    #[test]
    fn host_operation_explain_redacts_arguments_and_flags_mismatched_binding_revision() {
        let policy = Policy::parse(
            r#"
version = "2.0"
[hosts]
"*" = { egress = "deny" }
[agents.worker]
agent_id = "ag-11111111111111111111111111111111"
"#,
            crate::policy::Format::Toml,
        )
        .unwrap();
        let view = json!({
            "approval_id": "apr-host-op-1",
            "status": "pending",
            "agent": "worker",
            "action": {
                "kind": "host_operation",
                "agent": "worker",
                "host_binding": "demo-web",
                "binding_revision": "stale-rev-xyz",
                "capability": "serve",
                "request": {
                    "expires_at": 4_102_444_800_i64,
                    "untrusted_rationale": "Caller rationale",
                    "action": {
                        "invocation": {
                            "resource_id": "site-alpha",
                            "arguments": {"secret_path": "/srv/demo/private.txt"}
                        }
                    }
                }
            },
            "options": [
                {"id": "once", "status": "available", "effect": "Approve this host operation once"}
            ]
        });

        let shown = assess_approval_record(&policy, &view);
        assert!(!shown.analysis_complete);
        assert!(
            shown
                .gaps
                .iter()
                .any(|g| g.message.contains("Matching host binding revision")),
            "{:?}",
            shown.gaps
        );
        assert!(
            shown
                .allows
                .iter()
                .any(|l| l.contains("Resource: site-alpha")),
            "{:?}",
            shown.allows
        );
        assert!(
            shown
                .allows
                .iter()
                .any(|l| l.contains("secret_path=/srv/demo/private.txt")),
            "{:?}",
            shown.allows
        );
        assert_eq!(
            shown.untrusted_context.as_ref().map(|u| u.text.as_str()),
            Some("Caller rationale")
        );

        let explained = assess_approval_explanation_record(&policy, &view);
        assert!(explained.untrusted_context.is_none());
        assert!(
            !explained
                .allows
                .iter()
                .any(|l| l.contains("/srv/demo/private.txt")),
            "explain must redact raw caller arguments: {:?}",
            explained.allows
        );
        assert_eq!(
            explained.options[0].label, "Approve this host operation once",
            "host_operation must be in known_kind so explain never prints Unknown grant meaning"
        );
    }
}
