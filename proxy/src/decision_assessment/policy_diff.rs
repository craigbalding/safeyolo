//! Whole-policy assessment and restore projection onto `DecisionRecord`.
//!
//! Projects the structured output of `/admin/policy/assess` and
//! `/admin/policy/restore` into concise Tier-1 decision cards, Tier-2 human
//! details, and an opt-in sanitized unified diff of redacted TOML.

use std::collections::{BTreeMap, BTreeSet};

use safeyolo_audit_log::strip_terminal_escapes;
use safeyolo_operator_cli::decision_record::{
    AssessmentGap, AuthorityConflict, ComposedConsequence, DecisionEvidence, DecisionRecord,
    DecisionStatus, DecisionSubject, EvidenceSection, GapKind, MODEL_VERSION, PrincipalRef,
};
use serde_json::{Value, json};

use super::now_rfc3339;

const TIER1_ALLOWS_LIMIT: usize = 8;
const DIFF_CONTEXT_LINES: usize = 3;

/// Sanitize untrusted text for terminal display, stripping ANSI CSI/OSC escapes
/// and directional/control characters while keeping printable text readable.
fn sanitize_line(input: &str) -> String {
    strip_terminal_escapes(input)
        .chars()
        .filter(|c| {
            !matches!(
                c,
                '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
            ) && (!c.is_control() || *c == '\t')
        })
        .collect()
}

fn push_unique_gap(gaps: &mut Vec<AssessmentGap>, gap: AssessmentGap) {
    if !gaps
        .iter()
        .any(|existing| existing.kind == gap.kind && existing.message == gap.message)
    {
        gaps.push(gap);
    }
}

fn path_segments(change: &Value) -> Vec<String> {
    change["path"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(sanitize_line)
        .collect()
}

fn section_label(segments: &[String]) -> Option<String> {
    match segments {
        [] => None,
        [first] => Some(first.clone()),
        [first, second, ..]
            if matches!(
                first.as_str(),
                "controls" | "agents" | "hosts" | "host_bindings"
            ) =>
        {
            Some(format!("{first}.{second}"))
        }
        [first, ..] => Some(first.clone()),
    }
}

fn concise_scalar(value: &Value) -> String {
    match value {
        Value::Null => "absent".into(),
        Value::Bool(b) => if *b { "enabled" } else { "disabled" }.into(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => {
            let cleaned = sanitize_line(s);
            if cleaned.chars().count() > 64 {
                let prefix: String = cleaned.chars().take(61).collect();
                format!("{prefix}...")
            } else {
                cleaned
            }
        }
        Value::Array(items) => format!("{} item(s)", items.len()),
        Value::Object(map) => format!("{} setting(s)", map.len()),
    }
}

/// Format a host path without ellipsis truncation (required by the operator
/// interaction contract for writable and mounted host paths).
fn full_path_value(value: &Value) -> String {
    match value {
        Value::Null => "absent".into(),
        Value::String(s) => sanitize_line(s),
        other => sanitize_line(&other.to_string()),
    }
}

fn format_mounts_full(value: &Value) -> String {
    let Some(items) = value.as_array() else {
        return full_path_value(value);
    };
    if items.is_empty() {
        return "none".into();
    }
    items
        .iter()
        .map(|item| {
            if let Some(s) = item.as_str() {
                sanitize_line(s)
            } else if let Some(obj) = item.as_object() {
                let host = obj
                    .get("host")
                    .or_else(|| obj.get("source"))
                    .and_then(Value::as_str)
                    .map(sanitize_line)
                    .unwrap_or_default();
                let guest = obj
                    .get("guest")
                    .or_else(|| obj.get("target"))
                    .and_then(Value::as_str)
                    .map(sanitize_line)
                    .unwrap_or_default();
                let mode = if obj.get("readonly") == Some(&Value::Bool(true))
                    || obj.get("read_only") == Some(&Value::Bool(true))
                {
                    ":ro"
                } else {
                    ""
                };
                if !host.is_empty() && !guest.is_empty() {
                    format!("{host} -> {guest}{mode}")
                } else {
                    sanitize_line(&item.to_string())
                }
            } else {
                sanitize_line(&item.to_string())
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn summarize_structural_change(change: &Value) -> Option<String> {
    let segments = path_segments(change);
    if segments.is_empty() {
        return None;
    }
    let op = change["change"].as_str().unwrap_or("changed");
    let before = &change["before"];
    let after = &change["after"];
    let dotted = segments.join(".");

    let summary = match segments
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["controls", name, "enabled"] => match after.as_bool() {
            Some(false) => format!("Disable {name} enforcement"),
            Some(true) => format!("Enable {name} enforcement"),
            None => format!("Change {name} control enabled setting"),
        },
        ["controls", name, "action"] => {
            format!("Set {name} control action to {}", concise_scalar(after))
        }
        ["controls", name] => match after.as_object() {
            Some(map) if map.get("enabled") == Some(&Value::Bool(false)) => {
                format!("Disable {name} enforcement")
            }
            Some(map) if map.get("enabled") == Some(&Value::Bool(true)) => {
                format!("Enable {name} enforcement")
            }
            Some(map) if map.get("action").and_then(Value::as_str).is_some() => {
                format!(
                    "Set {name} control action to {}",
                    concise_scalar(&map["action"])
                )
            }
            _ => match op {
                "added" => format!("Configure {name} control"),
                "removed" => format!("Reset {name} control to defaults"),
                _ => format!("Update {name} control"),
            },
        },
        ["budget"] => format!(
            "Change request budget from {} to {}",
            concise_scalar(before),
            concise_scalar(after)
        ),
        ["hosts", host, "egress"] => format!(
            "Set default network access for {host} to {}",
            concise_scalar(after)
        ),
        ["hosts", host] => match op {
            "added" => format!("Add network host rule for {host}"),
            "removed" => format!("Remove network host rule for {host}"),
            _ => format!("Update network host rule for {host}"),
        },
        ["agents", agent, "folder"] => match op {
            "added" => format!(
                "Set {agent}'s workspace folder to {}",
                full_path_value(after)
            ),
            "removed" => format!(
                "Remove {agent}'s workspace folder {}",
                full_path_value(before)
            ),
            _ => format!(
                "Change {agent}'s workspace folder from {} to {}",
                full_path_value(before),
                full_path_value(after)
            ),
        },
        ["agents", agent, "mounts"] => match op {
            "added" => format!("Mount for {agent}: {}", format_mounts_full(after)),
            "removed" => format!("Remove mounts for {agent}: {}", format_mounts_full(before)),
            _ => format!(
                "Change mounts for {agent}: {} -> {}",
                format_mounts_full(before),
                format_mounts_full(after)
            ),
        },
        ["agents", agent, "hosts", host, "egress"] => format!(
            "Set {agent}'s network access to {host} to {}",
            concise_scalar(after)
        ),
        ["agents", agent, "hosts", host, ..] => match op {
            "added" => format!("Add {agent}'s network rule for {host}"),
            "removed" => format!("Remove {agent}'s network rule for {host}"),
            _ => format!("Update {agent}'s network rule for {host}"),
        },
        ["agents", agent, "services", service, ..] => match op {
            "added" => format!("Grant {agent} access to {service}"),
            "removed" => format!("Remove {agent}'s access to {service}"),
            _ => format!("Update {agent}'s {service} service access"),
        },
        ["agents", agent, "contract_bindings", ..] => {
            format!("Update {agent}'s contract bindings")
        }
        ["agents", agent, "grants", ..] => format!("Update {agent}'s gateway route grants"),
        ["host_bindings", name, ..] => match op {
            "added" => format!("Add host execution binding {name}"),
            "removed" => format!("Remove host execution binding {name}"),
            _ => format!("Update host execution binding {name}"),
        },
        ["support_grants", name, ..] => match op {
            "added" => format!("Add support grant {name}"),
            "removed" => format!("Remove support grant {name}"),
            _ => format!("Update support grant {name}"),
        },
        ["approval_delegations", name, ..] => match op {
            "added" => format!("Add approval delegation {name}"),
            "removed" => format!("Remove approval delegation {name}"),
            _ => format!("Update approval delegation {name}"),
        },
        ["authority_readers", ..] => "Update authority disclosure readers".into(),
        ["lists", name, ..] => match op {
            "added" => format!("Add list {name}"),
            "removed" => format!("Remove list {name}"),
            _ => format!("Update list {name}"),
        },
        _ => match op {
            "added" => format!("Add {dotted} ({})", concise_scalar(after)),
            "removed" => format!("Remove {dotted}"),
            _ => format!(
                "Change {dotted} ({} -> {})",
                concise_scalar(before),
                concise_scalar(after)
            ),
        },
    };
    Some(summary)
}

fn is_modelled_agent_key(sub: &str) -> bool {
    matches!(
        sub,
        "hosts"
            | "services"
            | "grants"
            | "contract_bindings"
            | "lifecycle"
            | "evidence_reads"
            | "folder"
            | "mounts"
            | "agent_id"
    ) || crate::services::effects::agent_configuration::consequence(sub).is_some()
}

fn summarize_structural_changes(change: &Value) -> Vec<String> {
    let segments = path_segments(change);
    if segments.len() == 2 && segments[0] == "agents" {
        let agent = &segments[1];
        let op = change["change"].as_str().unwrap_or("changed");
        let map = match op {
            "added" => change["after"].as_object(),
            "removed" => change["before"].as_object(),
            _ => None,
        };
        if let Some(obj) = map {
            let mut lines = Vec::new();
            let header = if op == "added" {
                format!("Add agent {agent}")
            } else {
                format!("Remove agent {agent}")
            };
            lines.push(header);
            if let Some(folder) = obj.get("folder") {
                if op == "added" {
                    lines.push(format!(
                        "Set {agent}'s workspace folder to {}",
                        full_path_value(folder)
                    ));
                } else {
                    lines.push(format!(
                        "Remove {agent}'s workspace folder {}",
                        full_path_value(folder)
                    ));
                }
            }
            if let Some(mounts) = obj.get("mounts") {
                if op == "added" {
                    lines.push(format!("Mount for {agent}: {}", format_mounts_full(mounts)));
                } else {
                    lines.push(format!(
                        "Remove mounts for {agent}: {}",
                        format_mounts_full(mounts)
                    ));
                }
            }
            let mut keys: Vec<&String> = obj.keys().collect();
            keys.sort();
            for key in keys {
                if matches!(key.as_str(), "folder" | "mounts" | "agent_id") {
                    continue;
                }
                let val = &obj[key];
                let clean_key = sanitize_line(key);
                if op == "added" {
                    lines.push(format!(
                        "Add agents.{agent}.{clean_key} ({})",
                        concise_scalar(val)
                    ));
                } else {
                    lines.push(format!("Remove agents.{agent}.{clean_key}"));
                }
            }
            return lines;
        }
    }
    summarize_structural_change(change).into_iter().collect()
}

fn is_generic_unmodelled_consequence(text: &str) -> bool {
    text.contains("Complete business effects for this field are not modelled")
        || text.contains("do not interpret missing warnings as safety")
}

/// Returns `true` only when a structural change path is genuinely modelled by
/// effective/network/service/authority/host_operations projections (so we avoid
/// duplicate generic warnings without swallowing truly unmodelled nested keys).
fn is_modelled_structural_path(segs: &[String], structural: &[Value]) -> bool {
    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    match refs.as_slice() {
        ["budget"] => true,
        ["controls", _, "enabled" | "action"] => true,
        ["controls", _] => structural
            .iter()
            .find(|c| path_segments(c) == segs)
            .and_then(|c| c["after"].as_object().or_else(|| c["before"].as_object()))
            .is_some_and(|map| {
                !map.is_empty()
                    && map
                        .keys()
                        .all(|k| matches!(k.as_str(), "enabled" | "action"))
            }),
        [
            "hosts",
            _,
            "egress" | "rate_limit" | "rate" | "methods" | "ports" | "paths" | "service" | "rules"
            | "unknown_creds" | "allow" | "expires" | "exceptions",
            ..,
        ] => true,
        ["hosts", _] => structural
            .iter()
            .find(|c| path_segments(c) == segs)
            .and_then(|c| c["after"].as_object().or_else(|| c["before"].as_object()))
            .is_some_and(|map| {
                !map.is_empty()
                    && map.keys().all(|k| {
                        matches!(
                            k.as_str(),
                            "egress"
                                | "rate_limit"
                                | "rate"
                                | "methods"
                                | "ports"
                                | "paths"
                                | "service"
                                | "rules"
                                | "unknown_creds"
                                | "allow"
                                | "expires"
                                | "exceptions"
                        )
                    })
            }),
        ["agents", _] => structural
            .iter()
            .find(|c| path_segments(c) == segs)
            .and_then(|c| c["after"].as_object().or_else(|| c["before"].as_object()))
            .is_some_and(|map| !map.is_empty() && map.keys().all(|k| is_modelled_agent_key(k))),
        ["agents", _, sub, ..] => is_modelled_agent_key(sub),
        [
            "support_grants"
            | "approval_delegations"
            | "authority_readers"
            | "lists"
            | "checks"
            | "check_rules"
            | "work_bindings"
            | "host_bindings",
            ..,
        ] => true,
        _ => false,
    }
}

struct PrincipalLookup {
    local_instance: String,
    names: BTreeMap<(String, String), String>,
}

impl PrincipalLookup {
    fn from_assessment(assessment: &Value) -> Self {
        let local_instance = sanitize_line(
            assessment["base"]["instance_id"]
                .as_str()
                .unwrap_or_default(),
        );
        let mut names = BTreeMap::new();
        for key in ["agents", "previous_agents"] {
            for binding in assessment["authority"][key]
                .as_array()
                .into_iter()
                .flatten()
            {
                if let (Some(name), Some(inst), Some(agent_id)) = (
                    binding["name"].as_str(),
                    binding["principal"]["instance_id"].as_str(),
                    binding["principal"]["agent_id"].as_str(),
                ) {
                    names
                        .entry((sanitize_line(inst), sanitize_line(agent_id)))
                        .or_insert_with(|| sanitize_line(name));
                }
            }
        }
        Self {
            local_instance,
            names,
        }
    }

    fn resolve_value(&self, principal: &Value) -> PrincipalRef {
        let inst = sanitize_line(principal["instance_id"].as_str().unwrap_or(""));
        let agent_id = sanitize_line(principal["agent_id"].as_str().unwrap_or(""));
        let name = self
            .names
            .get(&(inst.clone(), agent_id.clone()))
            .cloned()
            .unwrap_or_else(|| {
                if agent_id.is_empty() {
                    "unknown".into()
                } else {
                    agent_id.clone()
                }
            });
        if self.local_instance.is_empty() || inst == self.local_instance {
            PrincipalRef::local(name, agent_id, inst)
        } else {
            PrincipalRef::remote(name, agent_id, inst.clone(), inst)
        }
    }

    fn display(&self, principal: &Value) -> String {
        self.resolve_value(principal).display_name()
    }
}

fn format_fact_step(fact: &Value, lookup: &PrincipalLookup) -> String {
    let holder = lookup.display(&fact["holder"]);
    let cap = &fact["capability"];
    let cap_type = cap["type"].as_str().unwrap_or("access");
    let label = match cap_type {
        "guest_admin" => "full VM control",
        "inspection" => "inspection",
        "guest_logs" => "guest logs",
        "lifecycle" => "lifecycle control",
        "notifications" => "notifications",
        "gateway_use" => "gateway use",
        "approval_decision" => "approval review",
        "issued_permission" => "issued permission",
        other => other,
    };
    if let Some(target) = cap.get("target").filter(|v| v.is_object()) {
        format!("{holder} -> {} ({label})", lookup.display(target))
    } else if let Some(source) = fact["source_id"].as_str().filter(|s| !s.is_empty()) {
        format!("{holder} -> {} ({label})", sanitize_line(source))
    } else {
        format!("{holder} ({label})")
    }
}

fn collect_service_rules(entries: &Value) -> BTreeMap<(String, String, String), (String, String)> {
    let mut map = BTreeMap::new();
    for entry in entries.as_array().into_iter().flatten() {
        let agent = sanitize_line(entry["agent"].as_str().unwrap_or("agent"));
        let service = sanitize_line(entry["service"].as_str().unwrap_or("service"));
        if let Some(rules) = entry["model"]["rules"].as_object() {
            for (rule_id, rule) in rules {
                let status = rule["status"].as_str().unwrap_or("");
                if matches!(status, "match" | "unresolved")
                    && let Some(consequence) = rule["consequence"].as_str()
                {
                    map.insert(
                        (agent.clone(), service.clone(), sanitize_line(rule_id)),
                        (status.to_owned(), sanitize_line(consequence)),
                    );
                }
            }
        }
    }
    map
}

fn collect_host_operation_rules(
    entries: &Value,
) -> BTreeMap<(String, String, String), (String, String)> {
    let mut map = BTreeMap::new();
    for entry in entries.as_array().into_iter().flatten() {
        let binding = sanitize_line(entry["binding"].as_str().unwrap_or("binding"));
        let target = sanitize_line(entry["target_id"].as_str().unwrap_or("target"));
        let ee = &entry["enforcement_and_effects"];
        for section in [
            &ee["effective_authority"]["model"]["rules"],
            &ee["effective_authority"]["native_authority"]["model"]["rules"],
            &ee["standing_potential_authority"]["model"]["rules"],
            &ee["full_proposed_authority"]["model"]["rules"],
        ] {
            if let Some(rules) = section.as_object() {
                for (rule_id, rule) in rules {
                    let status = rule["status"].as_str().unwrap_or("");
                    if matches!(status, "match" | "unresolved") {
                        let consequence = rule["consequence"]
                            .as_str()
                            .or_else(|| rule["explanation"].as_str())
                            .map(sanitize_line)
                            .unwrap_or_else(|| format!("host rule {}", sanitize_line(rule_id)));
                        map.insert(
                            (binding.clone(), target.clone(), sanitize_line(rule_id)),
                            (status.to_owned(), consequence),
                        );
                    }
                }
            }
        }
    }
    map
}

fn format_host_operation_binding(entry: &Value) -> String {
    let binding = sanitize_line(entry["binding"].as_str().unwrap_or("binding"));
    let target = sanitize_line(entry["target_id"].as_str().unwrap_or("unknown"));
    let agent = entry["principal"]["run"]["agent"]
        .as_str()
        .or_else(|| entry["principal"]["agent"].as_str())
        .map(sanitize_line)
        .unwrap_or_else(|| "unknown".into());
    let mut op_parts = Vec::new();
    if let Some(ops_map) = entry["full_grant"]["operations"].as_object() {
        let mut names: Vec<&String> = ops_map.keys().collect();
        names.sort();
        for op_name in names {
            let scope = &ops_map[op_name];
            let mut details = Vec::new();
            if let Some(calls) = scope["budgets"]["calls"].as_u64() {
                details.push(format!("call limit {calls}"));
            }
            if let Some(principal) = host_operation_principal(entry, op_name) {
                details.push(format!("principal {principal}"));
            }
            if details.is_empty() {
                op_parts.push(sanitize_line(op_name));
            } else {
                op_parts.push(format!(
                    "{} ({})",
                    sanitize_line(op_name),
                    details.join(", ")
                ));
            }
        }
    }
    let ops_text = if op_parts.is_empty() {
        "none".into()
    } else {
        op_parts.join(", ")
    };
    format!("{binding}: {agent} -> target {target} (operations: {ops_text})")
}

fn host_operation_principal(entry: &Value, op_name: &str) -> Option<String> {
    let eff = &entry["enforcement_and_effects"]["effective_authority"];
    for direct_list in [
        eff["model"]["direct"].as_array(),
        eff["native_authority"]["model"]["direct"].as_array(),
    ]
    .into_iter()
    .flatten()
    {
        for item in direct_list {
            let matches_op = item["permission"]["operation"].as_str() == Some(op_name)
                || item["operation"].as_str() == Some(op_name)
                || item["path"].as_str() == Some(&format!("/operations/{op_name}"));
            if !matches_op {
                continue;
            }
            if let Some(val) = item["scopes"]["account"]["principal"]["value"]
                .as_str()
                .filter(|s| !s.is_empty())
            {
                return Some(sanitize_line(val));
            }
            if let Some(auth) = item["execution_authority"].as_str() {
                if let Some(rest) = auth.split("execution principal ").nth(1) {
                    let principal = rest.split(';').next().unwrap_or(rest).trim();
                    if !principal.is_empty() {
                        return Some(sanitize_line(principal));
                    }
                }
                if let Some(rest) = auth.split("\"principal\":\"").nth(1) {
                    let principal = rest.split('"').next().unwrap_or(rest).trim();
                    if !principal.is_empty() {
                        return Some(sanitize_line(principal));
                    }
                }
            }
        }
    }
    None
}

fn host_operation_executables(entry: &Value) -> Vec<(String, String)> {
    let mut found = BTreeMap::new();
    let eff = &entry["enforcement_and_effects"]["effective_authority"];
    for direct_list in [
        eff["native_authority"]["model"]["direct"].as_array(),
        eff["model"]["direct"].as_array(),
    ]
    .into_iter()
    .flatten()
    {
        for item in direct_list {
            let op_name = item["permission"]["operation"]
                .as_str()
                .or_else(|| item["operation"].as_str())
                .or_else(|| {
                    item["path"]
                        .as_str()
                        .and_then(|p| p.strip_prefix("/operations/"))
                });
            let Some(op_name) = op_name else {
                continue;
            };
            if let Some(auth) = item["execution_authority"].as_str()
                && let Some(rest) = auth.split("Executable: ").nth(1)
            {
                let exec = rest.split(". Read paths:").next().unwrap_or(rest).trim();
                if !exec.is_empty() {
                    found
                        .entry(sanitize_line(op_name))
                        .or_insert_with(|| sanitize_line(exec));
                }
            }
        }
    }
    found.into_iter().collect()
}

fn format_host_operation_details(entry: &Value) -> Vec<String> {
    let mut lines = vec![format_host_operation_binding(entry)];
    for (op_name, exec) in host_operation_executables(entry) {
        lines.push(format!("  Operation {op_name} executable: {exec}"));
    }
    let endpoint = &entry["target_transport"];
    match endpoint["transport"].as_str() {
        Some("https") => {
            let host = sanitize_line(endpoint["host"].as_str().unwrap_or("unknown"));
            let port = endpoint["port"]
                .as_u64()
                .map(|p| p.to_string())
                .unwrap_or_else(|| "unknown".into());
            let trust = match endpoint["certificate_pem"].as_str() {
                Some(pem) => {
                    let digest = ring::digest::digest(&ring::digest::SHA256, pem.as_bytes());
                    let hash: String = digest
                        .as_ref()
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect();
                    format!("pinned certificate; SHA256 of PEM: {hash}")
                }
                None => "no certificate recorded".into(),
            };
            lines.push(format!("  Transport: HTTPS to {host}:{port} ({trust})"));
        }
        Some("unix") => {
            let socket = sanitize_line(endpoint["socket"].as_str().unwrap_or("unknown"));
            let uid = endpoint["executor_uid"]
                .as_u64()
                .map(|u| u.to_string())
                .unwrap_or_else(|| "unknown".into());
            lines.push(format!(
                "  Transport: Unix socket {socket} (executor UID {uid})"
            ));
        }
        _ => {}
    }
    if let Some(custody) = entry["credential_custody"].as_str() {
        lines.push(format!("  Credential custody: {}", sanitize_line(custody)));
    }
    if let Some(caps) = entry["recorded_target_network_enforcement"]
        .get("platform_capabilities")
        .and_then(Value::as_object)
    {
        let landlock_abi = caps.get("landlock_abi").and_then(Value::as_u64);
        let tcp_enforced = caps
            .get("linux_tcp_bind_port_enforcement")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if tcp_enforced {
            let abi_suffix = landlock_abi
                .map(|abi| format!(" (ABI v{abi})"))
                .unwrap_or_default();
            lines.push(format!(
                "  Linux TCP bind port enforcement: Landlock{abi_suffix} enforces declared TCP ports (port-only; bind IP address pinning requires listener_handoff)"
            ));
        } else if let Some(abi) = landlock_abi {
            lines.push(format!(
                "  Linux TCP bind port enforcement: unavailable (Landlock ABI v{abi} < v4; self-bound TCP listeners are direction-only)"
            ));
        }
    }
    if let Some(expires_at) = entry["full_grant"]["expires_at"].as_i64()
        && let Some(formatted) = format_timestamp_ms(expires_at.saturating_mul(1000))
    {
        lines.push(format!("  Grant expires: {formatted}"));
    }
    lines
}

fn summarize_host_grant_deltas(binding: &str, before: &Value, after: &Value) -> Vec<String> {
    let mut deltas = Vec::new();
    let before_ops = before["full_grant"]["operations"].as_object();
    let after_ops = after["full_grant"]["operations"].as_object();
    if let Some(after_map) = after_ops {
        let mut names: Vec<&String> = after_map.keys().collect();
        names.sort();
        for op in names {
            let after_scope = &after_map[op];
            let before_scope = before_ops.and_then(|m| m.get(op));
            if before_scope == Some(after_scope) {
                continue;
            }
            let op_clean = sanitize_line(op);
            let Some(prev) = before_scope else {
                deltas.push(format!("Host binding {binding}: add operation {op_clean}"));
                continue;
            };
            if prev["arguments"] != after_scope["arguments"]
                && let (Some(prev_args), Some(after_args)) = (
                    prev["arguments"].as_object(),
                    after_scope["arguments"].as_object(),
                )
            {
                let mut arg_keys: BTreeSet<&String> = prev_args.keys().collect();
                arg_keys.extend(after_args.keys());
                for arg in arg_keys {
                    let b = prev_args.get(arg).unwrap_or(&Value::Null);
                    let a = after_args.get(arg).unwrap_or(&Value::Null);
                    if b != a {
                        deltas.push(format!(
                            "Host binding {binding}: {op_clean} argument {} changed from {} to {}",
                            sanitize_line(arg),
                            sanitize_line(&b.to_string()),
                            sanitize_line(&a.to_string()),
                        ));
                    }
                }
            }
            if prev["resources"] != after_scope["resources"] {
                deltas.push(format!(
                    "Host binding {binding}: {op_clean} resources changed from {} to {}",
                    sanitize_line(&prev["resources"].to_string()),
                    sanitize_line(&after_scope["resources"].to_string()),
                ));
            }
            if prev["budgets"] != after_scope["budgets"] {
                deltas.push(format!(
                    "Host binding {binding}: {op_clean} budgets changed from {} to {}",
                    sanitize_line(&prev["budgets"].to_string()),
                    sanitize_line(&after_scope["budgets"].to_string()),
                ));
            }
        }
    }
    if let Some(before_map) = before_ops {
        let mut removed: Vec<&String> = before_map
            .keys()
            .filter(|op| !after_ops.is_some_and(|m| m.contains_key(*op)))
            .collect();
        removed.sort();
        for op in removed {
            deltas.push(format!(
                "Host binding {binding}: remove operation {}",
                sanitize_line(op)
            ));
        }
    }
    deltas
}

fn format_timestamp_ms(ms: i64) -> Option<String> {
    let dt = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000).ok()?;
    dt.replace_nanosecond(0)
        .ok()?
        .format(&time::format_description::well_known::Rfc3339)
        .ok()
}

/// Project a whole-policy assessment JSON object (from `/admin/policy/assess` or
/// `result["assessment"]` of `/admin/policy/restore`) onto a canonical
/// `DecisionRecord`.
pub fn assess_policy_assessment_record(
    assessment: &Value,
    title: &str,
    status_override: Option<DecisionStatus>,
) -> DecisionRecord {
    let current_state = &assessment["current_state"];
    let base_matches_active = current_state["base_matches_active"].as_bool();
    let base_matches_saved = current_state["base_matches_saved"].as_bool();
    let saved_matches_active = current_state["saved_matches_active"].as_bool();
    let inputs_match = current_state["captured_inputs_match_active"].as_bool();

    let status = status_override.unwrap_or_else(|| {
        if base_matches_active == Some(false) || base_matches_saved == Some(false) {
            DecisionStatus::Stale {
                reason: "Policy changed since snapshot".into(),
            }
        } else {
            DecisionStatus::Pending
        }
    });

    let structural = assessment["structural_changes"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let mut changed_sections = Vec::new();
    let mut seen_sections = BTreeSet::new();
    let mut all_change_lines = Vec::new();
    let mut seen_change_lines = BTreeSet::new();

    for change in structural {
        let segs = path_segments(change);
        if let Some(sec) = section_label(&segs)
            && seen_sections.insert(sec.clone())
        {
            changed_sections.push(sec);
        }
        for summary in summarize_structural_changes(change) {
            if seen_change_lines.insert(summary.clone()) {
                all_change_lines.push(summary);
            }
        }
    }

    // Include project service_changes if present (e.g. dependency adoption reviews).
    if let Some(svc_changes) = assessment["service_changes"].as_array() {
        for item in svc_changes {
            if let Some(svc) = item["service"]
                .as_str()
                .or_else(|| item["name"].as_str())
                .map(sanitize_line)
            {
                let line = format!("Service definition change: {svc}");
                if seen_sections.insert("services".into()) {
                    changed_sections.push("services".into());
                }
                if seen_change_lines.insert(line.clone()) {
                    all_change_lines.push(line);
                }
            }
        }
    }

    // Project host_operations binding deltas cleanly into changed summaries.
    let before_host_ops: BTreeMap<String, &Value> = assessment["host_operations"]["before"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| Some((sanitize_line(e["binding"].as_str()?), e)))
        .collect();
    let after_host_ops: BTreeMap<String, &Value> = assessment["host_operations"]["after"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| Some((sanitize_line(e["binding"].as_str()?), e)))
        .collect();
    let mut host_op_lines = Vec::new();
    for (name, after_entry) in &after_host_ops {
        let formatted = format_host_operation_binding(after_entry);
        host_op_lines.extend(format_host_operation_details(after_entry));
        if before_host_ops.get(name) != Some(after_entry) {
            if let Some(before_entry) = before_host_ops.get(name) {
                let deltas = summarize_host_grant_deltas(name, before_entry, after_entry);
                if deltas.is_empty() {
                    let line = format!("Host binding updated — {formatted}");
                    if seen_change_lines.insert(line.clone()) {
                        all_change_lines.push(line);
                    }
                } else {
                    for line in deltas {
                        if seen_change_lines.insert(line.clone()) {
                            all_change_lines.push(line);
                        }
                    }
                }
            } else {
                let line = format!("Host binding added — {formatted}");
                if seen_change_lines.insert(line.clone()) {
                    all_change_lines.push(line);
                }
            }
        }
    }
    for name in before_host_ops.keys() {
        if !after_host_ops.contains_key(name) {
            let line = format!("Host binding removed — {name}");
            if seen_change_lines.insert(line.clone()) {
                all_change_lines.push(line);
            }
        }
    }

    if changed_sections.is_empty() {
        changed_sections.push("No structural changes".into());
    }

    let mut allows: Vec<String> = all_change_lines
        .iter()
        .take(TIER1_ALLOWS_LIMIT)
        .cloned()
        .collect();
    if all_change_lines.len() > TIER1_ALLOWS_LIMIT {
        let extra = all_change_lines.len() - TIER1_ALLOWS_LIMIT;
        allows.push(format!(
            "+ {extra} more change(s) (inspect details to see all)"
        ));
    }
    if allows.is_empty() {
        allows.push("No policy changes relative to the selected snapshot".into());
    }

    let mut consequences = Vec::new();
    let mut seen_consequences = BTreeSet::new();
    let mut conflicts = Vec::new();
    let mut gaps = Vec::new();
    let mut analysis_complete = true;
    let mut new_chains = Vec::new();

    // 1. High-signal policy change consequences (skipping duplicate generic warnings for modelled subpaths).
    let mut unmodelled_paths = Vec::new();
    for item in assessment["consequences"].as_array().into_iter().flatten() {
        if let Some(text) = item.as_str() {
            let cleaned = sanitize_line(text);
            if is_generic_unmodelled_consequence(&cleaned) {
                continue;
            }
            if cleaned.contains("Effective assessment is incomplete") {
                analysis_complete = false;
                push_unique_gap(
                    &mut gaps,
                    AssessmentGap {
                        kind: GapKind::Other,
                        message: cleaned,
                    },
                );
            } else if seen_consequences.insert(cleaned.clone()) {
                consequences.push(ComposedConsequence {
                    headline: cleaned,
                    detail: None,
                    chain: Vec::new(),
                    rule_id: None,
                });
            }
        } else if let Some(obj) = item.as_object()
            && let Some(meaning) = obj.get("consequence").and_then(Value::as_str)
        {
            let cleaned = sanitize_line(meaning);
            let segs = path_segments(item);
            let dotted = segs.join(".");
            if is_generic_unmodelled_consequence(&cleaned) {
                if !dotted.is_empty() && !is_modelled_structural_path(&segs, structural) {
                    unmodelled_paths.push(dotted);
                }
                continue;
            }
            let headline = if dotted.is_empty() {
                cleaned
            } else {
                format!("{dotted}: {cleaned}")
            };
            if seen_consequences.insert(headline.clone()) {
                consequences.push(ComposedConsequence {
                    headline,
                    detail: None,
                    chain: if dotted.is_empty() {
                        Vec::new()
                    } else {
                        vec![dotted]
                    },
                    rule_id: None,
                });
            }
        }
    }
    if !unmodelled_paths.is_empty() {
        unmodelled_paths.sort();
        unmodelled_paths.dedup();
        let preview = if unmodelled_paths.len() <= 3 {
            unmodelled_paths.join(", ")
        } else {
            format!(
                "{}, and {} more",
                unmodelled_paths[..3].join(", "),
                unmodelled_paths.len() - 3
            )
        };
        push_unique_gap(
            &mut gaps,
            AssessmentGap {
                kind: GapKind::Other,
                message: format!("Unmodelled policy field(s) changed: {preview}"),
            },
        );
    }

    // 2. Composed service effects (services.before vs services.after), including
    // unresolved -> match transitions and route-projection limitations.
    let before_svc_rules = collect_service_rules(&assessment["services"]["before"]);
    let after_svc_rules = collect_service_rules(&assessment["services"]["after"]);
    for ((agent, service, rule_id), (rule_status, consequence)) in &after_svc_rules {
        let key = (agent.clone(), service.clone(), rule_id.clone());
        if before_svc_rules
            .get(&key)
            .is_some_and(|(prev_status, _)| prev_status == rule_status)
        {
            continue;
        }
        let prefix = if rule_status == "unresolved" {
            format!("{agent} ({service}, unresolved)")
        } else {
            format!("{agent} ({service})")
        };
        let headline = format!("{prefix}: {consequence}");
        if seen_consequences.insert(headline.clone()) {
            new_chains.push(format!("{agent} -> {service} ({rule_id})"));
            consequences.push(ComposedConsequence {
                headline,
                detail: None,
                chain: vec![agent.clone(), service.clone(), rule_id.clone()],
                rule_id: Some(rule_id.clone()),
            });
        }
    }
    for entry in assessment["services"]["after"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let agent = sanitize_line(entry["agent"].as_str().unwrap_or("agent"));
        let service = sanitize_line(entry["service"].as_str().unwrap_or("service"));
        if let Some(cov) = entry["coverage"].as_str()
            && (cov.contains("uncharacterised") || cov.contains("unavailable"))
        {
            analysis_complete = false;
            push_unique_gap(
                &mut gaps,
                AssessmentGap {
                    kind: GapKind::Other,
                    message: format!("{agent}'s {service} access has no adopted effect model"),
                },
            );
        }
        for cond in entry["model"]["unresolved_conditions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            analysis_complete = false;
            push_unique_gap(
                &mut gaps,
                AssessmentGap {
                    kind: GapKind::Other,
                    message: format!("{agent} ({service}): {}", sanitize_line(cond)),
                },
            );
        }
        for lim in entry["limitations"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            let cleaned = sanitize_line(lim);
            if cleaned.is_empty() {
                continue;
            }
            let lower = cleaned.to_ascii_lowercase();
            let kind = if lower.contains("budget") {
                GapKind::BudgetReached
            } else if lower.contains("uncharacterised")
                || lower.contains("unmodeled")
                || lower.contains("unmodelled")
                || lower.contains("route")
            {
                GapKind::UnmodeledRoute
            } else {
                GapKind::Other
            };
            analysis_complete = false;
            push_unique_gap(
                &mut gaps,
                AssessmentGap {
                    kind,
                    message: format!("{agent} ({service}): {cleaned}"),
                },
            );
        }
    }

    // 3. Host operations effects and gaps (host_operations.before vs host_operations.after).
    let before_host_rules = collect_host_operation_rules(&assessment["host_operations"]["before"]);
    let after_host_rules = collect_host_operation_rules(&assessment["host_operations"]["after"]);
    for ((binding, target, rule_id), (rule_status, consequence)) in &after_host_rules {
        let key = (binding.clone(), target.clone(), rule_id.clone());
        if before_host_rules
            .get(&key)
            .is_some_and(|(prev_status, _)| prev_status == rule_status)
        {
            continue;
        }
        let prefix = if rule_status == "unresolved" {
            format!("Host binding {binding} ({target}, unresolved)")
        } else {
            format!("Host binding {binding} ({target})")
        };
        let headline = format!("{prefix}: {consequence}");
        if seen_consequences.insert(headline.clone()) {
            new_chains.push(format!("host:{binding} -> {target} ({rule_id})"));
            consequences.push(ComposedConsequence {
                headline,
                detail: None,
                chain: vec![binding.clone(), target.clone(), rule_id.clone()],
                rule_id: Some(rule_id.clone()),
            });
        }
    }
    for (name, entry) in &after_host_ops {
        let target = sanitize_line(entry["target_id"].as_str().unwrap_or("target"));
        let ee = &entry["enforcement_and_effects"];
        if ee["status"] == "unavailable" {
            let reason = ee["reason"]
                .as_str()
                .map(sanitize_line)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "target effect assessment unavailable".into());
            analysis_complete = false;
            push_unique_gap(
                &mut gaps,
                AssessmentGap {
                    kind: GapKind::Other,
                    message: format!("Host binding {name} ({target}): {reason}"),
                },
            );
        }
        if ee["effective_authority"]["model"]["status"] == "uncharacterised" {
            analysis_complete = false;
            push_unique_gap(
                &mut gaps,
                AssessmentGap {
                    kind: GapKind::Other,
                    message: format!(
                        "Host binding {name} ({target}) has an uncharacterised operation model"
                    ),
                },
            );
        }
        for model in [
            &ee["effective_authority"]["model"],
            &ee["effective_authority"]["native_authority"]["model"],
            &ee["standing_potential_authority"]["model"],
            &ee["full_proposed_authority"]["model"],
        ] {
            for cond in model["unresolved_conditions"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                let cleaned = sanitize_line(cond);
                if !cleaned.is_empty() {
                    analysis_complete = false;
                    push_unique_gap(
                        &mut gaps,
                        AssessmentGap {
                            kind: GapKind::Other,
                            message: format!("Host binding {name} ({target}): {cleaned}"),
                        },
                    );
                }
            }
            for direct in model["direct"].as_array().into_iter().flatten() {
                for cond in direct["unresolved_conditions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    let cleaned = sanitize_line(cond);
                    if !cleaned.is_empty() {
                        analysis_complete = false;
                        push_unique_gap(
                            &mut gaps,
                            AssessmentGap {
                                kind: GapKind::Other,
                                message: format!("Host binding {name} ({target}): {cleaned}"),
                            },
                        );
                    }
                }
            }
        }
    }

    // 4. Authority graph reach deltas, common-control conflicts, and budget/frontier gaps.
    let lookup = PrincipalLookup::from_assessment(assessment);
    let after_facts: BTreeMap<&str, &Value> = assessment["authority"]["after_facts"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|fact| Some((fact["fact_id"].as_str()?, fact)))
        .collect();

    for effect in assessment["authority"]["added"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let controller = lookup.display(&effect["controller"]);
        let chain_text = effect["path"]
            .as_array()
            .map(|ids| {
                ids.iter()
                    .filter_map(|id| after_facts.get(id.as_str()?))
                    .map(|fact| format_fact_step(fact, &lookup))
                    .collect::<Vec<_>>()
                    .join("; ")
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| sanitize_line(effect["explanation"].as_str().unwrap_or("")));
        if !chain_text.is_empty() {
            new_chains.push(chain_text.clone());
            let headline = format!("Authority added for {controller}: {chain_text}");
            if seen_consequences.insert(headline.clone()) {
                consequences.push(ComposedConsequence {
                    headline,
                    detail: None,
                    chain: vec![controller],
                    rule_id: None,
                });
            }
        }
    }

    let before_common: BTreeSet<(String, String, String)> =
        assessment["authority"]["before"]["common_control"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|row| {
                (
                    lookup.display(&row["controller"]),
                    lookup.display(&row["reviewer"]),
                    lookup.display(&row["beneficiary"]),
                )
            })
            .collect();

    for row in assessment["authority"]["after"]["common_control"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let controller = lookup.resolve_value(&row["controller"]);
        let reviewer = lookup.resolve_value(&row["reviewer"]);
        let beneficiary = lookup.resolve_value(&row["beneficiary"]);
        let key = (
            controller.display_name(),
            reviewer.display_name(),
            beneficiary.display_name(),
        );
        let is_new = !before_common.contains(&key);
        let summary = if is_new {
            format!(
                "New reviewer conflict: {} controls both reviewer {} and beneficiary {}",
                controller.display_name(),
                reviewer.display_name(),
                beneficiary.display_name()
            )
        } else {
            format!(
                "Reviewer conflict: {} controls both reviewer {} and beneficiary {}",
                controller.display_name(),
                reviewer.display_name(),
                beneficiary.display_name()
            )
        };
        let resolve_chain = |ids: &Value, root: &PrincipalRef| -> Vec<String> {
            let mut nodes = vec![root.display_name()];
            for id in ids.as_array().into_iter().flatten() {
                if let Some(fact) = id.as_str().and_then(|k| after_facts.get(k))
                    && let Some(target) = fact["capability"].get("target")
                    && target.is_object()
                {
                    nodes.push(lookup.display(target));
                }
            }
            nodes
        };
        let reviewer_chain = resolve_chain(&row["reviewer_path"], &controller);
        let beneficiary_chain = resolve_chain(&row["beneficiary_path"], &controller);
        conflicts.push(AuthorityConflict {
            controller,
            reviewer,
            beneficiary,
            summary,
            reviewer_chain,
            beneficiary_chain,
        });
    }

    for warning in assessment["authority"]["warnings"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let text = warning
            .as_str()
            .map(sanitize_line)
            .or_else(|| warning["message"].as_str().map(sanitize_line));
        if let Some(text) = text.filter(|s| !s.is_empty())
            && seen_consequences.insert(text.clone())
        {
            consequences.push(ComposedConsequence {
                headline: text,
                detail: None,
                chain: Vec::new(),
                rule_id: None,
            });
        }
    }

    for limit in assessment["authority"]["limitations"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        let cleaned = sanitize_line(limit);
        if cleaned.is_empty() || cleaned.starts_with("Source-derived authority only.") {
            continue;
        }
        let kind = if cleaned.to_ascii_lowercase().contains("budget") {
            GapKind::BudgetReached
        } else {
            GapKind::Other
        };
        analysis_complete = false;
        push_unique_gap(
            &mut gaps,
            AssessmentGap {
                kind,
                message: cleaned,
            },
        );
    }

    // 5. Concrete validity, staleness, dependency, structural-budget, and network-truncation gaps.
    for limit in assessment["limitations"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        let cleaned = sanitize_line(limit);
        if cleaned.to_ascii_lowercase().contains("budget reached") {
            analysis_complete = false;
            push_unique_gap(
                &mut gaps,
                AssessmentGap {
                    kind: GapKind::BudgetReached,
                    message: cleaned,
                },
            );
        }
    }
    if assessment["network"]["truncated"] == true {
        analysis_complete = false;
        push_unique_gap(
            &mut gaps,
            AssessmentGap {
                kind: GapKind::BudgetReached,
                message: "Network effect preview reached its case limit; additional host rules are not previewed.".into(),
            },
        );
    }
    if assessment["valid"] != true {
        analysis_complete = false;
        push_unique_gap(
            &mut gaps,
            AssessmentGap {
                kind: GapKind::Other,
                message: "Candidate did not complete full effective policy compilation.".into(),
            },
        );
    }
    if base_matches_active == Some(false) {
        analysis_complete = false;
        push_unique_gap(
            &mut gaps,
            AssessmentGap {
                kind: GapKind::Other,
                message: "Active running policy changed since this snapshot was captured.".into(),
            },
        );
    }
    if base_matches_saved == Some(false) {
        analysis_complete = false;
        push_unique_gap(
            &mut gaps,
            AssessmentGap {
                kind: GapKind::Other,
                message: "Saved policy.toml changed since this snapshot was captured.".into(),
            },
        );
    }
    if saved_matches_active == Some(false) {
        analysis_complete = false;
        push_unique_gap(
            &mut gaps,
            AssessmentGap {
                kind: GapKind::Other,
                message: "Saved policy.toml differs from the running proxy policy.".into(),
            },
        );
    }
    if inputs_match == Some(false) {
        analysis_complete = false;
        push_unique_gap(
            &mut gaps,
            AssessmentGap {
                kind: GapKind::Other,
                message: "Adopted list or service inputs changed since this snapshot was captured."
                    .into(),
            },
        );
    }
    for dep in assessment["dependencies"].as_array().into_iter().flatten() {
        let dep_status = dep["status"].as_str().unwrap_or("");
        if dep_status != "adopted_definition" && !dep_status.is_empty() {
            let kind = sanitize_line(dep["kind"].as_str().unwrap_or("dependency"));
            let name = sanitize_line(
                dep["service"]
                    .as_str()
                    .or_else(|| dep["name"].as_str())
                    .or_else(|| dep["path"].as_str())
                    .unwrap_or("unknown"),
            );
            analysis_complete = false;
            push_unique_gap(
                &mut gaps,
                AssessmentGap {
                    kind: GapKind::Other,
                    message: format!(
                        "{kind} '{name}' requires trusted adoption ({})",
                        sanitize_line(dep_status)
                    ),
                },
            );
        }
    }

    // 6. Tier-2 structured evidence sections.
    let mut extra_sections = Vec::new();
    let mut state_lines = Vec::new();
    if let Some(id) = assessment["assessment_id"].as_str() {
        state_lines.push(format!("Assessment ID: {}", sanitize_line(id)));
    }
    if let Some(base_id) = assessment["base"]["snapshot_request_id"].as_str() {
        state_lines.push(format!("Base snapshot: {}", sanitize_line(base_id)));
    }
    if let Some(matched) = base_matches_active {
        state_lines.push(format!(
            "Base matches active policy: {}",
            if matched { "yes" } else { "no" }
        ));
    }
    if let Some(matched) = base_matches_saved {
        state_lines.push(format!(
            "Base matches saved policy: {}",
            if matched { "yes" } else { "no" }
        ));
    }
    if let Some(matched) = saved_matches_active {
        state_lines.push(format!(
            "Saved policy matches active policy: {}",
            if matched { "yes" } else { "no" }
        ));
    }
    if let Some(matched) = inputs_match {
        state_lines.push(format!(
            "Adopted inputs match snapshot: {}",
            if matched { "yes" } else { "no" }
        ));
    }
    if !state_lines.is_empty() {
        extra_sections.push(EvidenceSection {
            heading: "Assessment state".into(),
            lines: state_lines,
        });
    }

    if !all_change_lines.is_empty() {
        extra_sections.push(EvidenceSection {
            heading: "Structural changes".into(),
            lines: all_change_lines.clone(),
        });
    }

    if !host_op_lines.is_empty() {
        extra_sections.push(EvidenceSection {
            heading: "Host operation bindings".into(),
            lines: host_op_lines,
        });
    }

    // Changed network cases.
    let mut network_lines = Vec::new();
    for case in assessment["network"]["cases"]
        .as_array()
        .into_iter()
        .flatten()
    {
        if case["before"] != case["after"] {
            let scope = case["agent"]
                .as_str()
                .map(|a| format!("{} -> ", sanitize_line(a)))
                .unwrap_or_else(|| "default -> ".into());
            let host = sanitize_line(case["host"].as_str().unwrap_or("*"));
            let before_eff = sanitize_line(case["before"]["effect"].as_str().unwrap_or("unknown"));
            let after_eff = sanitize_line(case["after"]["effect"].as_str().unwrap_or("unknown"));
            network_lines.push(format!("{scope}{host}: {before_eff} -> {after_eff}"));
        }
    }
    if !network_lines.is_empty() {
        extra_sections.push(EvidenceSection {
            heading: "Network effect changes".into(),
            lines: network_lines,
        });
    }

    // Narrower alternatives.
    let mut alt_lines = Vec::new();
    for alt in assessment["alternatives"].as_array().into_iter().flatten() {
        let kind = sanitize_line(alt["kind"].as_str().unwrap_or("alternative"));
        let path = path_segments(alt).join(".");
        let removes = alt["removes"].as_str().map(sanitize_line);
        let line = match (path.is_empty(), removes) {
            (false, Some(rem)) => format!("{kind} ({path}): removes {rem}"),
            (false, None) => format!("{kind} ({path})"),
            (true, Some(rem)) => format!("{kind}: removes {rem}"),
            (true, None) => kind,
        };
        alt_lines.push(line);
    }
    if !alt_lines.is_empty() {
        extra_sections.push(EvidenceSection {
            heading: "Safer alternatives".into(),
            lines: alt_lines,
        });
    }

    let exact_diff_available = assessment["exact_diff"]["before"].is_string()
        && assessment["exact_diff"]["after"].is_string();

    let decision_id = assessment["assessment_id"]
        .as_str()
        .or_else(|| assessment["candidate_revision"].as_str())
        .unwrap_or("policy-assessment")
        .to_owned();
    let evaluated_at_rfc3339 = current_state["observed_at_ms"]
        .as_i64()
        .and_then(format_timestamp_ms)
        .unwrap_or_else(now_rfc3339);

    let before_rev = assessment["base"]["saved_source_revision"]
        .as_str()
        .map(|s| s.chars().take(12).collect::<String>())
        .unwrap_or_else(|| "snapshot".into());
    let after_rev = assessment["candidate_revision"]
        .as_str()
        .map(|s| s.chars().take(12).collect::<String>())
        .unwrap_or_else(|| "candidate".into());

    let before_summary = format!("Retained snapshot revision {before_rev}");
    let after_summary = if all_change_lines.is_empty() {
        format!("Candidate revision {after_rev} (no structural changes)")
    } else {
        format!(
            "Candidate revision {after_rev} ({} structural change(s) across {})",
            all_change_lines.len(),
            changed_sections.join(", ")
        )
    };

    DecisionRecord {
        decision_id,
        model_version: MODEL_VERSION.to_owned(),
        evaluated_at_rfc3339,
        status,
        title: title.to_owned(),
        subject: DecisionSubject::PolicyDiff {
            changed_sections,
            exact_diff_available,
        },
        allows,
        replaces: None,
        consequences,
        conflicts,
        gaps,
        analysis_complete,
        options: Vec::new(),
        untrusted_context: None,
        acknowledgment: json!({
            "assessment_id": assessment["assessment_id"],
            "candidate_revision": assessment["candidate_revision"],
        }),
        evidence: DecisionEvidence {
            instance_display: None,
            instance_id: assessment["base"]["instance_id"]
                .as_str()
                .map(sanitize_line),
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

/// Render a sanitized unified diff of the redacted `exact_diff.before` and
/// `exact_diff.after` TOML documents from a policy assessment.
pub fn render_redacted_toml_diff(assessment: &Value) -> Option<String> {
    let before_raw = assessment["exact_diff"]["before"].as_str()?;
    let after_raw = assessment["exact_diff"]["after"].as_str()?;

    let before_lines: Vec<String> = before_raw.lines().map(sanitize_line).collect();
    let after_lines: Vec<String> = after_raw.lines().map(sanitize_line).collect();

    if before_lines == after_lines {
        let note = if before_raw == after_raw {
            "No textual TOML changes."
        } else {
            "No printable TOML changes (control characters omitted)."
        };
        return Some(format!(
            "Redacted TOML diff (untrusted authored source; literal secrets omitted):\n  {note}\n"
        ));
    }

    let ops = diff_lines(&before_lines, &after_lines);
    let mut out = String::from(
        "Redacted TOML diff (untrusted authored source; literal secrets omitted):\n--- before (redacted)\n+++ after (redacted)\n",
    );

    let change_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(idx, op)| (!matches!(op, DiffOp::Equal(_, _))).then_some(idx))
        .collect();

    let mut hunks: Vec<(usize, usize)> = Vec::new();
    for idx in change_indices {
        let start = idx.saturating_sub(DIFF_CONTEXT_LINES);
        let end = (idx + DIFF_CONTEXT_LINES + 1).min(ops.len());
        if let Some((_, prev_end)) = hunks.last_mut()
            && start <= *prev_end
        {
            *prev_end = (*prev_end).max(end);
        } else {
            hunks.push((start, end));
        }
    }

    for (start, end) in hunks {
        let slice = &ops[start..end];
        let old_start = slice
            .iter()
            .find_map(|op| match op {
                DiffOp::Equal(a, _) | DiffOp::Delete(a) => Some(a + 1),
                DiffOp::Insert(_) => None,
            })
            .unwrap_or(1);
        let new_start = slice
            .iter()
            .find_map(|op| match op {
                DiffOp::Equal(_, b) | DiffOp::Insert(b) => Some(b + 1),
                DiffOp::Delete(_) => None,
            })
            .unwrap_or(1);
        let old_count = slice
            .iter()
            .filter(|op| matches!(op, DiffOp::Equal(_, _) | DiffOp::Delete(_)))
            .count();
        let new_count = slice
            .iter()
            .filter(|op| matches!(op, DiffOp::Equal(_, _) | DiffOp::Insert(_)))
            .count();
        out.push_str(&format!(
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@\n"
        ));
        for op in slice {
            match op {
                DiffOp::Equal(a, _) => {
                    out.push(' ');
                    out.push_str(&before_lines[*a]);
                    out.push('\n');
                }
                DiffOp::Delete(a) => {
                    out.push('-');
                    out.push_str(&before_lines[*a]);
                    out.push('\n');
                }
                DiffOp::Insert(b) => {
                    out.push('+');
                    out.push_str(&after_lines[*b]);
                    out.push('\n');
                }
            }
        }
    }
    Some(out)
}

#[derive(Clone, Copy)]
enum DiffOp {
    Equal(usize, usize),
    Delete(usize),
    Insert(usize),
}

/// Bounded LCS diff over trimmed middle slice; falls back to delete+insert
/// when the DP table would exceed 2,000,000 cells (~8 MiB).
fn diff_lines(before: &[String], after: &[String]) -> Vec<DiffOp> {
    let mut prefix = 0;
    while prefix < before.len() && prefix < after.len() && before[prefix] == after[prefix] {
        prefix += 1;
    }
    let mut suffix = 0;
    while suffix + prefix < before.len()
        && suffix + prefix < after.len()
        && before[before.len() - 1 - suffix] == after[after.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let mut ops = Vec::with_capacity(before.len().max(after.len()));
    for i in 0..prefix {
        ops.push(DiffOp::Equal(i, i));
    }

    let mid_a = &before[prefix..before.len() - suffix];
    let mid_b = &after[prefix..after.len() - suffix];
    let n = mid_a.len();
    let m = mid_b.len();

    if n == 0 || m == 0 || n.saturating_mul(m) > 2_000_000 {
        for i in 0..n {
            ops.push(DiffOp::Delete(prefix + i));
        }
        for j in 0..m {
            ops.push(DiffOp::Insert(prefix + j));
        }
    } else {
        let cols = m + 1;
        let mut dp = vec![0u32; (n + 1) * cols];
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                dp[i * cols + j] = if mid_a[i] == mid_b[j] {
                    dp[(i + 1) * cols + (j + 1)] + 1
                } else {
                    dp[(i + 1) * cols + j].max(dp[i * cols + (j + 1)])
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < n && j < m {
            if mid_a[i] == mid_b[j] {
                ops.push(DiffOp::Equal(prefix + i, prefix + j));
                i += 1;
                j += 1;
            } else if dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)] {
                ops.push(DiffOp::Delete(prefix + i));
                i += 1;
            } else {
                ops.push(DiffOp::Insert(prefix + j));
                j += 1;
            }
        }
        while i < n {
            ops.push(DiffOp::Delete(prefix + i));
            i += 1;
        }
        while j < m {
            ops.push(DiffOp::Insert(prefix + j));
            j += 1;
        }
    }

    for k in 0..suffix {
        ops.push(DiffOp::Equal(
            before.len() - suffix + k,
            after.len() - suffix + k,
        ));
    }
    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projects_controls_services_authority_conflicts_and_concrete_gaps() {
        let long_folder =
            "/home/operator/very/deeply/nested/workspace/project-alpha-beta-gamma-delta/subdir";
        let assessment = json!({
            "assessment_id": "assm-1234",
            "candidate_revision": "abcdef0123456789",
            "valid": true,
            "base": {
                "instance_id": "sy-local",
                "snapshot_request_id": "req-snap-1",
                "saved_source_revision": "1111112222223333"
            },
            "current_state": {
                "base_matches_active": true,
                "base_matches_saved": true,
                "saved_matches_active": true,
                "captured_inputs_match_active": true,
                "observed_at_ms": 1_798_750_000_000i64
            },
            "structural_changes": [
                {"path": ["controls", "network", "enabled"], "change": "changed", "before": true, "after": false},
                {"path": ["budget"], "change": "changed", "before": 40, "after": 41},
                {"path": ["agents", "dron", "folder"], "change": "added", "before": null, "after": long_folder},
                {"path": ["agents", "dron", "mounts"], "change": "added", "before": null, "after": ["/srv/shared/data:/workspace/data:ro"]}
            ],
            "consequences": [
                {"path": ["controls", "network", "enabled"], "consequence": "Enforcement is disabled for this control and its affected traffic."},
                {"path": ["budget"], "consequence": "Request-budget changes alter the policy revision used by run-scoped credential approvals."},
                {"path": ["agents", "dron", "unknown_nested"], "consequence": "The exact structural change is retained. Complete business effects for this field are not modelled; do not interpret missing warnings as safety."}
            ],
            "services": {
                "before": [{
                    "agent": "dron",
                    "service": "github",
                    "model": {
                        "rules": {
                            "self_checked_pull_request": {
                                "status": "unresolved",
                                "consequence": "Same agent can open pull requests and publish completed check runs on the same repository"
                            }
                        }
                    }
                }],
                "after": [{
                    "agent": "dron",
                    "service": "github",
                    "coverage": "adopted_partial_model",
                    "model": {
                        "rules": {
                            "self_checked_pull_request": {
                                "status": "match",
                                "consequence": "Same agent can open pull requests and publish completed check runs on the same repository"
                            }
                        }
                    }
                }]
            },
            "authority": {
                "agents": [
                    {"name": "codey", "principal": {"instance_id": "sy-local", "agent_id": "ag-1"}},
                    {"name": "reviewer", "principal": {"instance_id": "sy-local", "agent_id": "ag-2"}},
                    {"name": "dron", "principal": {"instance_id": "sy-local", "agent_id": "ag-3"}}
                ],
                "before": {"common_control": []},
                "after": {
                    "common_control": [{
                        "controller": {"instance_id": "sy-local", "agent_id": "ag-1"},
                        "reviewer": {"instance_id": "sy-local", "agent_id": "ag-2"},
                        "beneficiary": {"instance_id": "sy-local", "agent_id": "ag-3"},
                        "reviewer_path": [],
                        "beneficiary_path": []
                    }]
                },
                "after_facts": [{
                    "fact_id": "f1",
                    "source_id": "codey-dron",
                    "holder": {"instance_id": "sy-local", "agent_id": "ag-1"},
                    "capability": {"type": "guest_admin", "target": {"instance_id": "sy-local", "agent_id": "ag-3"}}
                }],
                "added": [{
                    "controller": {"instance_id": "sy-local", "agent_id": "ag-1"},
                    "fact_id": "f1",
                    "path": ["f1"],
                    "explanation": "raw-uuid"
                }],
                "limitations": ["Source-derived authority only."]
            },
            "exact_diff": {
                "before": "budget = 40\n",
                "after": "budget = 41\n# \u{202e}\u{1b}[31mFORGED\n[controls.network]\nenabled = false\n"
            },
            "dependencies": [
                {"kind": "service_definition", "service": "github", "status": "adopted_definition"}
            ]
        });

        let record =
            assess_policy_assessment_record(&assessment, "Policy candidate assessment", None);
        assert_eq!(record.status, DecisionStatus::Pending);
        assert!(record.analysis_complete);
        assert!(
            record
                .allows
                .iter()
                .any(|a| a.contains("Disable network enforcement"))
        );
        // Writable/mounted host paths must never be ellipsis-truncated.
        assert!(
            record.allows.iter().any(|a| a.contains(long_folder)),
            "{:?}",
            record.allows
        );
        assert!(
            record
                .allows
                .iter()
                .any(|a| a.contains("/srv/shared/data:/workspace/data:ro")),
            "{:?}",
            record.allows
        );
        assert!(
            record
                .consequences
                .iter()
                .any(|c| c.headline.contains("Enforcement is disabled"))
        );
        // Unresolved -> match transition must surface.
        assert!(record.consequences.iter().any(|c| {
            c.headline
                .contains("open pull requests and publish completed check runs")
        }));
        assert!(
            record
                .consequences
                .iter()
                .any(|c| c.headline.contains("codey -> dron (full VM control)"))
        );
        assert_eq!(record.conflicts.len(), 1);
        assert!(
            record.conflicts[0]
                .summary
                .contains("codey controls both reviewer reviewer and beneficiary dron")
        );
        assert!(
            !record
                .gaps
                .iter()
                .any(|g| g.message.contains("Source-derived authority only"))
        );
        // Unknown nested key under modelled root `agents` must NOT be swallowed.
        assert!(
            record
                .gaps
                .iter()
                .any(|g| g.message.contains("agents.dron.unknown_nested")),
            "{:?}",
            record.gaps
        );

        let diff = render_redacted_toml_diff(&assessment).unwrap();
        assert!(diff.contains("-budget = 40"));
        assert!(diff.contains("+budget = 41"));
        assert!(!diff.contains('\u{1b}'));
        assert!(!diff.contains('\u{202e}'));
    }

    #[test]
    fn projects_host_operations_and_all_budget_and_route_gaps() {
        let assessment = json!({
            "valid": true,
            "current_state": {
                "base_matches_active": true,
                "base_matches_saved": true,
                "saved_matches_active": true,
                "captured_inputs_match_active": true
            },
            "structural_changes": [
                {"path": ["host_bindings", "owned"], "change": "added", "before": null, "after": {"endpoint": {"certificate_pem": "-----BEGIN CERTIFICATE-----\nSECRET"}}}
            ],
            "host_operations": {
                "before": [],
                "after": [{
                    "binding": "owned",
                    "target_id": "win-host-1",
                    "principal": {"run": {"agent": "worker"}},
                    "full_grant": {"operations": {"restart": {}, "status": {}}},
                    "enforcement_and_effects": {
                        "status": "unavailable",
                        "reason": "stale target snapshot"
                    }
                }]
            },
            "services": {
                "before": [],
                "after": [{
                    "agent": "worker",
                    "service": "jobs",
                    "coverage": "adopted_partial_model",
                    "limitations": ["The route partition has incomplete pattern coverage or reached its work budget; additional authority is unknown."]
                }]
            },
            "network": {"truncated": true, "cases": []},
            "authority": {
                "limitations": [
                    "Source-derived authority only.",
                    "depth budget at sy-local:ag-9; additional reach is unknown"
                ]
            },
            "limitations": [
                "Structural change budget reached; additional changes are unknown."
            ]
        });

        let record =
            assess_policy_assessment_record(&assessment, "Policy candidate assessment", None);
        assert!(!record.analysis_complete);
        assert!(
            record
                .allows
                .iter()
                .any(|a| a.contains("Host binding added") && a.contains("win-host-1")),
            "{:?}",
            record.allows
        );
        assert!(
            !record
                .allows
                .iter()
                .any(|a| a.contains("BEGIN CERTIFICATE")),
            "{:?}",
            record.allows
        );
        assert!(
            record
                .gaps
                .iter()
                .any(|g| g.message.contains("stale target snapshot")),
            "{:?}",
            record.gaps
        );
        assert!(
            record
                .gaps
                .iter()
                .any(|g| g.kind == GapKind::BudgetReached && g.message.contains("depth budget")),
            "{:?}",
            record.gaps
        );
        assert!(
            record
                .gaps
                .iter()
                .any(|g| g.kind == GapKind::BudgetReached && g.message.contains("route partition")),
            "{:?}",
            record.gaps
        );
        assert!(
            record.gaps.iter().any(|g| g.kind == GapKind::BudgetReached
                && g.message.contains("Structural change budget")),
            "{:?}",
            record.gaps
        );
        assert!(
            record.gaps.iter().any(|g| g.kind == GapKind::BudgetReached
                && g.message.contains("Network effect preview")),
            "{:?}",
            record.gaps
        );
    }

    #[test]
    fn stale_snapshot_and_budget_reached_mark_analysis_incomplete() {
        let assessment = json!({
            "valid": false,
            "current_state": {
                "base_matches_active": false,
                "base_matches_saved": true,
                "saved_matches_active": false,
                "captured_inputs_match_active": false
            },
            "authority": {
                "limitations": ["authority projection budget reached; further effects are unknown"]
            },
            "dependencies": [
                {"kind": "service_definition", "service": "custom", "status": "trusted_adoption_required"}
            ]
        });

        let record =
            assess_policy_assessment_record(&assessment, "Policy candidate assessment", None);
        assert!(matches!(record.status, DecisionStatus::Stale { .. }));
        assert!(!record.analysis_complete);
        assert!(record.gaps.iter().any(|g| g.kind == GapKind::BudgetReached));
        assert!(
            record
                .gaps
                .iter()
                .any(|g| g.message.contains("Active running policy changed"))
        );
        assert!(
            record
                .gaps
                .iter()
                .any(|g| g.message.contains("requires trusted adoption"))
        );
    }

    #[test]
    fn expands_new_agent_paths_and_surfaces_host_unresolved_and_removed_ops() {
        let long_folder = "/home/operator/workspaces/very-deep-project-directory/nested/subpath/for/untruncated/review";
        let long_mount = "/mnt/shared-operator-vault/team-secrets/readonly-config:/guest/config:ro";
        let assessment = json!({
            "valid": true,
            "current_state": {
                "base_matches_active": true,
                "base_matches_saved": true,
                "saved_matches_active": true,
                "captured_inputs_match_active": true
            },
            "structural_changes": [
                {
                    "path": ["agents", "fresh-worker"],
                    "change": "added",
                    "before": null,
                    "after": {
                        "agent_id": "ag-99999999999999999999999999999999",
                        "folder": long_folder,
                        "mounts": [long_mount],
                        "memory_mb": 1024
                    }
                }
            ],
            "host_operations": {
                "before": [
                    {
                        "binding": "ops",
                        "target_id": "srv-1",
                        "principal": {"run": {"agent": "fresh-worker"}},
                        "full_grant": {
                            "operations": {
                                "restart": {"arguments": {"wait": [5]}},
                                "deploy": {"arguments": {"env": ["staging"]}}
                            }
                        }
                    }
                ],
                "after": [
                    {
                        "binding": "ops",
                        "target_id": "srv-1",
                        "principal": {"run": {"agent": "fresh-worker"}},
                        "full_grant": {
                            "operations": {
                                "restart": {"arguments": {"wait": [5, 10]}}
                            }
                        },
                        "enforcement_and_effects": {
                            "effective_authority": {
                                "model": {
                                    "unresolved_conditions": ["Target backend network enforcement unverified"],
                                    "direct": [
                                        {
                                            "operation": "restart",
                                            "unresolved_conditions": ["Dynamic selector requires runtime check"]
                                        }
                                    ],
                                    "rules": {
                                        "restart_rule": {
                                            "status": "match",
                                            "consequence": "Restarts demo service"
                                        }
                                    }
                                }
                            }
                        }
                    }
                ]
            }
        });

        let record =
            assess_policy_assessment_record(&assessment, "Policy candidate assessment", None);
        assert!(
            record.allows.iter().any(|l| l.contains(long_folder)),
            "new agent full workspace folder must appear untruncated: {:?}",
            record.allows
        );
        assert!(
            record.allows.iter().any(|l| l.contains(long_mount)),
            "new agent full mount path must appear untruncated: {:?}",
            record.allows
        );
        assert!(
            record
                .allows
                .iter()
                .any(|l| l.contains("remove operation deploy")),
            "removed host operation must be surfaced alongside modified op: {:?}",
            record.allows
        );
        assert!(
            !record.analysis_complete,
            "host unresolved_conditions must clear analysis_complete"
        );
        assert!(
            record.gaps.iter().any(|g| g
                .message
                .contains("Target backend network enforcement unverified")),
            "{:?}",
            record.gaps
        );
        assert!(
            record.gaps.iter().any(|g| g
                .message
                .contains("Dynamic selector requires runtime check")),
            "{:?}",
            record.gaps
        );
        assert!(
            record
                .evidence
                .new_chains
                .iter()
                .all(|c| !c.starts_with("+ ")),
            "new_chains must not duplicate renderer '+ ' prefix: {:?}",
            record.evidence.new_chains
        );
    }

    #[test]
    fn host_operation_details_surfaces_attested_landlock_v4_port_enforcement_and_handoff_note() {
        let attested = json!({
            "binding": "buildbox",
            "target_id": "host-buildbox",
            "principal": {"run": {"agent": "alice"}},
            "full_grant": {"operations": {}},
            "recorded_target_network_enforcement": {
                "platform_capabilities": {
                    "landlock_abi": 4,
                    "linux_tcp_bind_port_enforcement": true
                }
            }
        });
        let lines = format_host_operation_details(&attested).join("\n");
        assert!(
            lines.contains("Landlock (ABI v4) enforces declared TCP ports"),
            "{lines}"
        );
        assert!(lines.contains("listener_handoff"), "{lines}");

        let old_abi = json!({
            "binding": "legacy",
            "target_id": "host-legacy",
            "principal": {"run": {"agent": "alice"}},
            "full_grant": {"operations": {}},
            "recorded_target_network_enforcement": {
                "platform_capabilities": {
                    "landlock_abi": 3,
                    "linux_tcp_bind_port_enforcement": false
                }
            }
        });
        let old_lines = format_host_operation_details(&old_abi).join("\n");
        assert!(
            old_lines.contains("unavailable (Landlock ABI v3 < v4"),
            "{old_lines}"
        );
    }
}
