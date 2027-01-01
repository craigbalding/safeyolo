//! Shared host-execution authority projection onto `DecisionRecord`.
//!
//! Used by `policy_change` (`host_operations` diff), per-invocation `host_operation`
//! approvals, and offline `safeyolo services assess-host` so every host-authority
//! review surface speaks one concrete, honest Tier-1/Tier-2 vocabulary.

use std::collections::{BTreeMap, BTreeSet};

use safeyolo_operator_cli::decision_record::{
    AssessmentGap, ComposedConsequence, DecisionEvidence, DecisionRecord, DecisionStatus,
    DecisionSubject, EvidenceSection, GapKind, MODEL_VERSION, PrincipalRef, UntrustedContext,
};
use serde_json::{Value, json};

use super::now_rfc3339;
use super::policy_diff::{format_timestamp_ms, sanitize_line};

pub(crate) const MAX_UNTRUSTED_INTENT_CHARS: usize = 400;

const UNIX_OS_PLUMBING_PREFIXES: &[&str] = &[
    "/lib",
    "/lib32",
    "/lib64",
    "/usr/lib",
    "/usr/lib32",
    "/usr/lib64",
    "/usr/libexec",
    "/usr/share",
    "/usr/local/lib",
    "/proc",
    "/sys",
    "/dev",
    "/System/Library",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/ld.so.preload",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/localtime",
    "/etc/nsswitch.conf",
    "/etc/passwd",
    "/etc/group",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/protocols",
    "/etc/services",
    "/etc/terminfo",
];

const WINDOWS_OS_PLUMBING_PREFIXES: &[&str] = &[
    "c:\\windows\\system32",
    "c:\\windows\\syswow64",
    "c:\\windows\\winsxs",
    "c:\\windows\\globalization",
];

/// Returns `true` when `raw_path` is standard OS runtime/loader/device plumbing
/// that should be omitted from Tier-1 scannable summaries (and retained verbatim
/// in Tier-2 evidence and JSON). Paths containing `..` traversal segments are
/// never treated as OS plumbing.
pub(crate) fn is_os_plumbing_path(raw_path: &str) -> bool {
    let path = raw_path.trim();
    if path.is_empty() {
        return false;
    }
    if path.split(['/', '\\']).any(|segment| segment == "..") {
        return false;
    }
    if UNIX_OS_PLUMBING_PREFIXES.iter().any(|prefix| {
        path == *prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }) {
        return true;
    }
    let lower_win = path.replace('/', "\\").to_ascii_lowercase();
    WINDOWS_OS_PLUMBING_PREFIXES.iter().any(|prefix| {
        lower_win == *prefix
            || lower_win
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('\\'))
    })
}

pub(crate) struct HostFilesSummary {
    pub(crate) tier1_line: String,
    pub(crate) has_writes: bool,
    pub(crate) tier2_lines: Vec<String>,
}

pub(crate) fn summarize_files(filesystem: &Value, broader: &[&str]) -> HostFilesSummary {
    let broader_fs = broader.contains(&"filesystem");
    let all_reads: Vec<String> = filesystem["read"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(sanitize_line)
        .filter(|s| !s.is_empty())
        .collect();
    let all_writes: Vec<String> = filesystem["write"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(sanitize_line)
        .filter(|s| !s.is_empty())
        .collect();

    let mut tier2_lines = Vec::new();
    if broader_fs {
        tier2_lines.push("Filesystem broader exception: workload account permissions".into());
    }
    if !all_reads.is_empty() {
        tier2_lines.push(format!("Read paths (all): {}", all_reads.join(", ")));
    }
    if !all_writes.is_empty() {
        tier2_lines.push(format!("Write paths (all): {}", all_writes.join(", ")));
    }

    if broader_fs {
        return HostFilesSummary {
            tier1_line: "Files: broader filesystem access (workload account permissions)".into(),
            has_writes: true,
            tier2_lines,
        };
    }

    let task_reads: Vec<String> = all_reads
        .iter()
        .filter(|p| !is_os_plumbing_path(p))
        .cloned()
        .collect();
    let task_writes: Vec<String> = all_writes
        .iter()
        .filter(|p| !is_os_plumbing_path(p))
        .cloned()
        .collect();
    let os_writes: Vec<String> = all_writes
        .iter()
        .filter(|p| is_os_plumbing_path(p))
        .cloned()
        .collect();
    // Writable OS paths are security-relevant and must never be hidden in Tier 1.
    let mut visible_writes = task_writes;
    visible_writes.extend(os_writes);

    let has_writes = !visible_writes.is_empty();
    let read_part = if !task_reads.is_empty() {
        format!("read {}", task_reads.join(", "))
    } else if !all_reads.is_empty() {
        "read OS runtime only (no task read paths)".into()
    } else {
        "no reads".into()
    };
    let write_part = if visible_writes.is_empty() {
        "no writes".into()
    } else {
        format!("write {}", visible_writes.join(", "))
    };
    let tier1_line = if all_reads.is_empty() && visible_writes.is_empty() {
        "Files: none".into()
    } else {
        format!("Files: {read_part}; {write_part}")
    };

    HostFilesSummary {
        tier1_line,
        has_writes,
        tier2_lines,
    }
}

pub(crate) struct HostNetworkSummary {
    pub(crate) tier1_line: String,
    pub(crate) has_listener: bool,
    pub(crate) tier2_lines: Vec<String>,
}

fn format_listener(listener: &Value) -> String {
    let addr = sanitize_line(listener["address"].as_str().unwrap_or("?"));
    let port = listener["port"]
        .as_u64()
        .map(|p| {
            if p == 0 {
                "ephemeral".to_owned()
            } else {
                p.to_string()
            }
        })
        .unwrap_or_else(|| "?".into());
    let transport = sanitize_line(listener["transport"].as_str().unwrap_or("tcp"));
    format!("{transport} {addr}:{port}")
}

fn format_handoff_candidates(handoff: &Value) -> String {
    let candidates: Vec<String> = handoff["candidates"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|c| {
            let transport = sanitize_line(c["transport"].as_str().unwrap_or("tcp"));
            let port = c["port"]
                .as_u64()
                .map(|p| p.to_string())
                .unwrap_or_else(|| "?".into());
            let target = c["address"]
                .as_str()
                .map(sanitize_line)
                .or_else(|| {
                    c["interface"]
                        .as_str()
                        .map(|iface| format!("iface {}", sanitize_line(iface)))
                })
                .unwrap_or_else(|| "?".into());
            format!("{transport} {target}:{port}")
        })
        .collect();
    if candidates.is_empty() {
        "selected socket".into()
    } else {
        candidates.join(", ")
    }
}

fn format_destination(dest: &Value) -> String {
    let host = sanitize_line(dest["host"].as_str().unwrap_or("?"));
    let port = dest["port"]
        .as_u64()
        .map(|p| p.to_string())
        .unwrap_or_else(|| "?".into());
    let transport = sanitize_line(dest["transport"].as_str().unwrap_or("tcp"));
    format!("{transport} {host}:{port}")
}

fn format_ipc(endpoint: &Value) -> String {
    let kind = sanitize_line(endpoint["kind"].as_str().unwrap_or("ipc"));
    let path = sanitize_line(endpoint["path"].as_str().unwrap_or("?"));
    format!("{kind}:{path}")
}

pub(crate) fn summarize_network(
    network: &Value,
    broader: &[&str],
    platform_caps: Option<&Value>,
) -> HostNetworkSummary {
    let destinations: Vec<String> = network["destinations"]
        .as_array()
        .into_iter()
        .flatten()
        .map(format_destination)
        .collect();
    let listeners: Vec<String> = network["listeners"]
        .as_array()
        .into_iter()
        .flatten()
        .map(format_listener)
        .collect();
    let handoff = network.get("listener_handoff").filter(|v| !v.is_null());
    let enforce_tcp_bind_ports = network["enforce_tcp_bind_ports"].as_bool().unwrap_or(false);
    let ipc: Vec<String> = network["ipc"]
        .as_array()
        .into_iter()
        .flatten()
        .map(format_ipc)
        .collect();
    let ordinary_outbound = broader.contains(&"linux_ordinary_outbound");
    let broader_net_ipc = broader.contains(&"network_ipc");

    let has_listener = handoff.is_some() || !listeners.is_empty();

    let mut parts = Vec::new();
    let mut tier2_lines = Vec::new();

    if let Some(handoff) = handoff {
        let formatted = format_handoff_candidates(handoff);
        parts.push(format!(
            "TCP listen via listener_handoff ({formatted}; exact IP+port pinned by host)"
        ));
        tier2_lines.push(format!(
            "Listener handoff: {formatted} (host binds socket before launch)"
        ));
    }
    if !listeners.is_empty() {
        let caps = platform_caps.and_then(Value::as_object);
        let landlock_abi = caps
            .and_then(|c| c.get("landlock_abi"))
            .and_then(Value::as_u64);
        let tcp_enforced = caps
            .and_then(|c| c.get("linux_tcp_bind_port_enforcement"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let has_tcp = network["listeners"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|l| l["transport"].as_str().unwrap_or("tcp") == "tcp");
        let enforcement_note = if !has_tcp {
            String::new()
        } else if tcp_enforced {
            let abi = landlock_abi
                .map(|v| format!(" ABI v{v}"))
                .unwrap_or_default();
            format!(
                " (Landlock{abi} enforces declared TCP ports; IP pinning needs listener_handoff)"
            )
        } else if let Some(abi) = landlock_abi {
            if enforce_tcp_bind_ports {
                format!(" (requires Landlock ABI v4+; launch fails closed on ABI v{abi})")
            } else {
                format!(" (Landlock ABI v{abi}: direction-only, TCP port not kernel-enforced)")
            }
        } else if enforce_tcp_bind_ports {
            " (requires Landlock ABI v4+; target port enforcement unverified)".into()
        } else {
            " (kernel TCP port enforcement unverified)".into()
        };
        parts.push(format!(
            "listen/accept on {}{enforcement_note}",
            listeners.join(", ")
        ));
        tier2_lines.push(format!(
            "Self-bound listeners: {}{enforcement_note}",
            listeners.join(", ")
        ));
    }

    if ordinary_outbound {
        parts.push("outbound TCP/UDP/ping allowed (any reachable destination)".into());
        tier2_lines.push(
            "Outbound network: Linux ordinary outbound (TCP, UDP, ping to any reachable destination)"
                .into(),
        );
    } else if !destinations.is_empty() {
        parts.push(format!("outbound connect to {}", destinations.join(", ")));
        tier2_lines.push(format!(
            "Outbound destinations: {}",
            destinations.join(", ")
        ));
    } else if has_listener || !ipc.is_empty() || broader_net_ipc {
        parts.push("outbound TCP connect denied".into());
        tier2_lines.push("Outbound TCP connect: denied".into());
    }

    if !ipc.is_empty() {
        parts.push(format!("local IPC ({})", ipc.join(", ")));
        tier2_lines.push(format!("Local IPC: {}", ipc.join(", ")));
    }
    if broader_net_ipc {
        parts.push("broader network/IPC mode (backend-dependent)".into());
        tier2_lines.push("Broader exception: network_ipc".into());
    }

    let tier1_line = if parts.is_empty() {
        "Network: none (disconnected)".into()
    } else {
        format!("Network: {}", parts.join("; "))
    };

    HostNetworkSummary {
        tier1_line,
        has_listener,
        tier2_lines,
    }
}

pub(crate) fn host_operation_principal(entry: &Value, op_name: &str) -> Option<String> {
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

pub(crate) fn host_operation_executables(entry: &Value) -> BTreeMap<String, String> {
    let mut found = BTreeMap::new();
    let eff = &entry["enforcement_and_effects"]["effective_authority"];
    extract_executables_from_effective(eff, &mut found);
    found
}

fn extract_executables_from_effective(eff: &Value, found: &mut BTreeMap<String, String>) {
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
}

pub(crate) struct HostBindingProjection {
    pub(crate) tier1_allows: Vec<String>,
    pub(crate) watch_out: Vec<String>,
    pub(crate) tier2_lines: Vec<String>,
}

/// Build clean Tier-1 scannable lines (hiding OS `/lib` plumbing and 16 MiB
/// transport/output limits) alongside complete Tier-2 evidence lines for a
/// `host_operations` binding entry.
pub(crate) fn project_host_binding(
    entry: &Value,
    header_line: String,
    include_tier1_details: bool,
) -> HostBindingProjection {
    let binding = sanitize_line(entry["binding"].as_str().unwrap_or("binding"));
    let target = sanitize_line(entry["target_id"].as_str().unwrap_or("unknown"));
    let executables = host_operation_executables(entry);
    let platform_caps = entry["recorded_target_network_enforcement"].get("platform_capabilities");
    let ceilings = entry["enforcement_and_effects"]["effective_authority"]["native_authority"]
        ["execution_ceilings"]
        .as_object();

    let mut tier1_allows = vec![header_line.clone()];
    let mut watch_out = Vec::new();
    let mut tier2_lines = vec![header_line];

    let mut any_writes = false;
    let mut any_listener = false;

    if let Some(ceilings) = ceilings {
        let multi_op = ceilings.len() > 1;
        let mut op_names: Vec<&String> = ceilings.keys().collect();
        op_names.sort();
        for op_name in op_names {
            let ceiling = &ceilings[op_name];
            let op_clean = sanitize_line(op_name);
            let prefix = if multi_op {
                format!("{binding}/{op_clean} — ")
            } else {
                String::new()
            };
            let broader: Vec<&str> = ceiling["broader"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();

            if let Some(exec) = executables.get(&op_clean) {
                if include_tier1_details {
                    tier1_allows.push(format!("{prefix}Executable: {exec}"));
                }
                tier2_lines.push(format!("  Operation {op_clean} executable: {exec}"));
            }

            let files = summarize_files(&ceiling["filesystem"], &broader);
            any_writes |= files.has_writes;
            if include_tier1_details {
                tier1_allows.push(format!("{prefix}{}", files.tier1_line));
            }
            for line in files.tier2_lines {
                tier2_lines.push(format!("  Operation {op_clean}: {line}"));
            }

            let net = summarize_network(&ceiling["network"], &broader, platform_caps);
            any_listener |= net.has_listener;
            if include_tier1_details {
                tier1_allows.push(format!("{prefix}{}", net.tier1_line));
            }
            for line in net.tier2_lines {
                tier2_lines.push(format!("  Operation {op_clean}: {line}"));
            }

            // Resource/output caps (such as the 16 MiB transport/output limit) stay in Tier 2.
            if let Some(res) = ceiling["resources"].as_object() {
                let mut res_parts = Vec::new();
                if let Some(timeout) = res.get("timeout_seconds").and_then(Value::as_u64) {
                    res_parts.push(format!("timeout {timeout}s"));
                }
                if let Some(out) = res.get("output_bytes").and_then(Value::as_u64) {
                    res_parts.push(format!("output cap {out} bytes"));
                }
                if let Some(mem) = res.get("memory_bytes").and_then(Value::as_u64) {
                    res_parts.push(format!("memory cap {mem} bytes"));
                }
                if let Some(procs) = res.get("processes").and_then(Value::as_u64) {
                    res_parts.push(format!("max processes {procs}"));
                }
                if !res_parts.is_empty() {
                    tier2_lines.push(format!(
                        "  Operation {op_clean} resource bounds: {}",
                        res_parts.join(", ")
                    ));
                }
            }
        }
    } else {
        for (op_name, exec) in &executables {
            if include_tier1_details {
                tier1_allows.push(format!("Executable ({op_name}): {exec}"));
            }
            tier2_lines.push(format!("  Operation {op_name} executable: {exec}"));
        }
    }

    if include_tier1_details && any_writes {
        tier1_allows.push(
            "Persistence: file changes persist after grant ends; expiry does not stop admitted jobs"
                .into(),
        );
    }

    if let Some(expires_at) = entry["full_grant"]["expires_at"].as_i64()
        && let Some(formatted) = format_timestamp_ms(expires_at.saturating_mul(1000))
    {
        if include_tier1_details {
            tier1_allows.push(format!("Grant expires: {formatted}"));
        }
        tier2_lines.push(format!("  Grant expires: {formatted}"));
    }

    // Transport, pinned cert digest, credential custody, and platform capability details in Tier 2.
    let endpoint = &entry["target_transport"];
    let mut https_control_channel = false;
    match endpoint["transport"].as_str() {
        Some("https") => {
            https_control_channel = true;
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
            tier2_lines.push(format!("  Transport: HTTPS to {host}:{port} ({trust})"));
        }
        Some("unix") => {
            let socket = sanitize_line(endpoint["socket"].as_str().unwrap_or("unknown"));
            let uid = endpoint["executor_uid"]
                .as_u64()
                .map(|u| u.to_string())
                .unwrap_or_else(|| "unknown".into());
            tier2_lines.push(format!(
                "  Transport: Unix socket {socket} (executor UID {uid})"
            ));
        }
        _ => {}
    }
    if let Some(custody) = entry["credential_custody"].as_str() {
        tier2_lines.push(format!("  Credential custody: {}", sanitize_line(custody)));
    }
    if let Some(caps) = platform_caps.and_then(Value::as_object) {
        let landlock_abi = caps.get("landlock_abi").and_then(Value::as_u64);
        let tcp_enforced = caps
            .get("linux_tcp_bind_port_enforcement")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if tcp_enforced {
            let abi_suffix = landlock_abi
                .map(|abi| format!(" (ABI v{abi})"))
                .unwrap_or_default();
            tier2_lines.push(format!(
                "  Linux TCP bind port enforcement: Landlock{abi_suffix} enforces declared TCP ports (port-only; bind IP address pinning requires listener_handoff)"
            ));
        } else if let Some(abi) = landlock_abi {
            tier2_lines.push(format!(
                "  Linux TCP bind port enforcement: unavailable (Landlock ABI v{abi} < v4; self-bound TCP listeners are direction-only)"
            ));
        }
    }

    let tls_not_app_auth = entry["service_readiness_and_reach"]["authentication"]
        .as_str()
        .is_some_and(|s| s.contains("control-channel TLS"));
    if any_listener && (https_control_channel || tls_not_app_auth) {
        watch_out.push(format!(
            "Host binding {binding} ({target}): control-channel TLS authenticates executor, not the application service"
        ));
    }

    HostBindingProjection {
        tier1_allows,
        watch_out,
        tier2_lines,
    }
}

/// Detect any `host_operations.after` entry whose `full_grant.expires_at` is at or
/// before `now_secs`. Returns the earliest expiry timestamp and affected binding names.
pub(crate) fn detect_expired_host_grants(
    after_entries: &Value,
    now_secs: i64,
) -> Option<(i64, Vec<String>)> {
    let mut earliest: Option<i64> = None;
    let mut names = Vec::new();
    for entry in after_entries.as_array().into_iter().flatten() {
        if let Some(exp) = entry["full_grant"]["expires_at"].as_i64()
            && exp <= now_secs
        {
            earliest = Some(earliest.map_or(exp, |prev| prev.min(exp)));
            names.push(sanitize_line(
                entry["binding"].as_str().unwrap_or("binding"),
            ));
        }
    }
    earliest.map(|exp| (exp, names))
}

/// Extract caller-supplied `agent_interpretation_of_intent` from `host_operations.after`
/// strictly as fenced `UntrustedContext`, capped to bound terminal height.
/// Never consulted when computing trusted authority fields.
pub(crate) fn extract_host_untrusted_intent(after_entries: &Value) -> Option<UntrustedContext> {
    let mut speaker: Option<String> = None;
    let mut blocks = Vec::new();
    for entry in after_entries.as_array().into_iter().flatten() {
        let Some(raw) = entry["agent_interpretation_of_intent"].as_str() else {
            continue;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if speaker.is_none() {
            speaker = entry["principal"]["run"]["agent"]
                .as_str()
                .or_else(|| entry["principal"]["agent"].as_str())
                .map(sanitize_line)
                .filter(|s| !s.is_empty());
        }
        blocks.push(trimmed.to_owned());
    }
    if blocks.is_empty() {
        return None;
    }
    let combined = blocks.join("\n\n");
    let capped = truncate_untrusted(&combined, MAX_UNTRUSTED_INTENT_CHARS);
    Some(UntrustedContext {
        speaker: speaker.unwrap_or_else(|| "agent".into()),
        text: capped,
    })
}

pub(crate) fn truncate_untrusted(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        text.to_owned()
    } else {
        let prefix: String = text.chars().take(max_chars).collect();
        format!("{prefix}... (truncated)")
    }
}

/// Project the structured output of `safeyolo services assess-host` onto a
/// canonical `DecisionRecord` for Tier-1/Tier-2 rendering.
pub fn assess_host_decision_record(value: &Value, source: &str, grant: &str) -> DecisionRecord {
    let target_id = sanitize_line(value["target_id"].as_str().unwrap_or("unknown"));
    let grant_label = sanitize_line(grant);
    let agent_name = value["principal"]["run"]["agent"]
        .as_str()
        .or_else(|| value["principal"]["agent"].as_str())
        .map(sanitize_line)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "principal".into());
    let agent_id = value["principal"]["run"]["agent_id"]
        .as_str()
        .map(sanitize_line)
        .unwrap_or_default();

    let now_secs = crate::host_execution::now() as i64;
    let grant_expires = value["proposed_grant"]["expires_at"].as_i64().or_else(|| {
        value["current_grants"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|g| g["grant_id"].as_str() == Some(grant))
            .or_else(|| {
                value["current_grants"]
                    .as_array()
                    .and_then(|arr| arr.first())
            })
            .and_then(|g| g["expires_at"].as_i64())
    });

    let (status, duration) = match grant_expires {
        Some(exp) if exp <= now_secs => {
            let ended_at = format_timestamp_ms(exp.saturating_mul(1000))
                .unwrap_or_else(|| format!("unix:{exp}"));
            (
                DecisionStatus::Expired {
                    ended_at: ended_at.clone(),
                },
                format!("expired {ended_at}"),
            )
        }
        Some(exp) => {
            let formatted = format_timestamp_ms(exp.saturating_mul(1000))
                .unwrap_or_else(|| format!("unix:{exp}"));
            (DecisionStatus::Pending, format!("until {formatted}"))
        }
        None => (DecisionStatus::Pending, "offline assessment".into()),
    };

    let effective = &value["effective_authority"];
    let mut executables = BTreeMap::new();
    extract_executables_from_effective(effective, &mut executables);

    let mut allows = Vec::new();
    let mut tier2_ops = Vec::new();
    let mut any_writes = false;
    let mut target_principal: Option<PrincipalRef> = None;

    if let Some(operations) = effective["native_authority"]["execution_ceilings"].as_object() {
        let multi_op = operations.len() > 1;
        let mut names: Vec<&String> = operations.keys().collect();
        names.sort();
        for op_name in names {
            let execution = &operations[op_name];
            let op_clean = sanitize_line(op_name);
            let prefix = if multi_op {
                format!("{op_clean} — ")
            } else {
                String::new()
            };
            let broader: Vec<&str> = execution["broader"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();

            if let Some(exec) = executables.get(&op_clean) {
                allows.push(format!("{prefix}Executable: {exec}"));
                tier2_ops.push(format!("Operation {op_clean} executable: {exec}"));
            } else {
                allows.push(format!("Operation: {op_clean}"));
            }

            let files = summarize_files(&execution["filesystem"], &broader);
            any_writes |= files.has_writes;
            allows.push(format!("{prefix}{}", files.tier1_line));
            for line in files.tier2_lines {
                tier2_ops.push(format!("Operation {op_clean}: {line}"));
            }

            let net = summarize_network(&execution["network"], &broader, None);
            allows.push(format!("{prefix}{}", net.tier1_line));
            for line in net.tier2_lines {
                tier2_ops.push(format!("Operation {op_clean}: {line}"));
            }

            if let Some(delegated) = execution["delegated_services"]
                .as_array()
                .filter(|arr| !arr.is_empty())
            {
                let services: Vec<String> = delegated
                    .iter()
                    .map(|d| {
                        format!(
                            "{}/{}",
                            sanitize_line(d["service"].as_str().unwrap_or("?")),
                            sanitize_line(d["capability"].as_str().unwrap_or("?"))
                        )
                    })
                    .collect();
                allows.push(format!(
                    "{prefix}Delegated services: {}",
                    services.join(", ")
                ));
                tier2_ops.push(format!(
                    "Operation {op_clean} delegated services: {}",
                    services.join(", ")
                ));
            }
            if let Some(res) = execution["resources"].as_object() {
                let mut res_parts = Vec::new();
                if let Some(timeout) = res.get("timeout_seconds").and_then(Value::as_u64) {
                    res_parts.push(format!("timeout {timeout}s"));
                }
                if let Some(out) = res.get("output_bytes").and_then(Value::as_u64) {
                    res_parts.push(format!("output cap {out} bytes"));
                }
                if let Some(mem) = res.get("memory_bytes").and_then(Value::as_u64) {
                    res_parts.push(format!("memory cap {mem} bytes"));
                }
                if let Some(procs) = res.get("processes").and_then(Value::as_u64) {
                    res_parts.push(format!("max processes {procs}"));
                }
                if !res_parts.is_empty() {
                    tier2_ops.push(format!(
                        "Operation {op_clean} resource bounds: {}",
                        res_parts.join(", ")
                    ));
                }
            }
        }
    }

    // Extract target execution principal if present on direct model entries.
    for direct in effective["native_authority"]["model"]["direct"]
        .as_array()
        .into_iter()
        .flatten()
    {
        if let Some(principal) = direct["scopes"]["account"]["principal"]["value"]
            .as_str()
            .filter(|s| !s.is_empty())
        {
            target_principal = Some(PrincipalRef::local(sanitize_line(principal), "", ""));
            break;
        }
    }

    if any_writes {
        allows.push(
            "Persistence: file changes persist after grant ends; expiry does not stop admitted jobs"
                .into(),
        );
    }

    let mut consequences = Vec::new();
    let mut seen_consequences = BTreeSet::new();
    for (label, section) in [
        ("Effective", &effective["model"]["rules"]),
        ("Native", &effective["native_authority"]["model"]["rules"]),
        (
            "Proposed",
            &value["full_proposed_authority"]["model"]["rules"],
        ),
    ] {
        if let Some(rules) = section.as_object() {
            for (rule_id, rule) in rules {
                let rule_status = rule["status"].as_str().unwrap_or("");
                if matches!(rule_status, "match" | "unresolved") {
                    let text = rule["consequence"]
                        .as_str()
                        .or_else(|| rule["explanation"].as_str())
                        .map(sanitize_line)
                        .unwrap_or_else(|| format!("host rule {}", sanitize_line(rule_id)));
                    let headline = if label == "Proposed" {
                        format!("Full proposed grant: {text}")
                    } else {
                        text
                    };
                    if seen_consequences.insert(headline.clone()) {
                        consequences.push(ComposedConsequence {
                            headline,
                            detail: None,
                            chain: vec![target_id.clone(), sanitize_line(rule_id)],
                            rule_id: Some(sanitize_line(rule_id)),
                        });
                    }
                }
            }
        }
    }

    let mut gaps = Vec::new();
    let mut analysis_complete = true;
    if matches!(status, DecisionStatus::Expired { .. }) {
        analysis_complete = false;
        gaps.push(AssessmentGap {
            kind: GapKind::Other,
            message: "Selected host grant is expired; target enrollment stays reusable, but a fresh grant is required.".into(),
        });
    }
    if effective["model"]["status"] == "uncharacterised" {
        analysis_complete = false;
        gaps.push(AssessmentGap {
            kind: GapKind::Other,
            message: "Selected host operation model is uncharacterised; only native execution bounds are modeled.".into(),
        });
    }
    let unresolved: BTreeSet<String> = effective["model"]["direct"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|d| {
            d["unresolved_effects"]
                .as_array()
                .into_iter()
                .flatten()
                .chain(d["unresolved_conditions"].as_array().into_iter().flatten())
        })
        .filter_map(Value::as_str)
        .map(sanitize_line)
        .filter(|s| !s.is_empty())
        .collect();
    for item in unresolved {
        analysis_complete = false;
        gaps.push(AssessmentGap {
            kind: GapKind::Other,
            message: item,
        });
    }

    let mut extra_sections = vec![EvidenceSection {
        heading: "Assessment source".into(),
        lines: vec![
            format!("Source file: {}", sanitize_line(source)),
            format!(
                "Issuer: {}",
                sanitize_line(value["issuer_id"].as_str().unwrap_or("unknown"))
            ),
            "Mode: offline configuration assessment (no target contact)".into(),
        ],
    }];
    if !tier2_ops.is_empty() {
        extra_sections.push(EvidenceSection {
            heading: "Host operation bounds".into(),
            lines: tier2_ops,
        });
    }
    if let Some(alts) = effective["alternatives"].as_object()
        && !alts.is_empty()
    {
        let mut alt_lines = Vec::new();
        for (id, alt) in alts {
            let summary = alt["summary"]
                .as_str()
                .or_else(|| alt["description"].as_str())
                .map(sanitize_line)
                .unwrap_or_else(|| sanitize_line(id));
            alt_lines.push(format!("{}: {summary}", sanitize_line(id)));
        }
        extra_sections.push(EvidenceSection {
            heading: "Narrower alternatives".into(),
            lines: alt_lines,
        });
    }

    let decision_id = value["input_revision"]
        .as_str()
        .map(sanitize_line)
        .unwrap_or_else(|| format!("host-assess:{target_id}:{grant_label}"));

    DecisionRecord {
        decision_id,
        model_version: MODEL_VERSION.to_owned(),
        evaluated_at_rfc3339: now_rfc3339(),
        status,
        title: format!("Host authority — {target_id}"),
        subject: DecisionSubject::SingleGrant {
            actor: PrincipalRef::local(agent_name, agent_id, ""),
            target_label: format!("{target_id} / {grant_label}"),
            target_principal,
            credential: None,
            duration,
        },
        allows,
        replaces: None,
        consequences,
        conflicts: Vec::new(),
        gaps,
        analysis_complete,
        options: Vec::new(),
        untrusted_context: None,
        acknowledgment: json!({
            "target_id": value["target_id"],
            "issuer_id": value["issuer_id"],
            "grant_id": grant,
            "input_revision": value["input_revision"],
        }),
        evidence: DecisionEvidence {
            instance_display: None,
            instance_id: None,
            before_summary: format!("Offline target config ({})", sanitize_line(source)),
            after_summary: format!("Grant {grant_label} on target {target_id}"),
            after_lines: Vec::new(),
            new_chains: Vec::new(),
            unchanged_summary: None,
            owner_coverage: Vec::new(),
            extra_sections,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decision_assessment::policy_diff::assess_policy_assessment_record;

    fn ensure_output_installed() {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            safeyolo_operator_output::install();
        });
    }

    fn g26_host_entry(
        intent: &str,
        broader: Value,
        network: Value,
        platform_caps: Value,
        expires_at: i64,
    ) -> Value {
        json!({
            "binding": "demo-web",
            "target_id": "host-demo",
            "principal": {"run": {"agent": "alice", "agent_id": "ag-11111111111111111111111111111111"}},
            "agent_interpretation_of_intent": intent,
            "full_grant": {
                "expires_at": expires_at,
                "operations": {
                    "serve": {
                        "budgets": {"calls": 1}
                    }
                }
            },
            "target_transport": {
                "transport": "https",
                "host": "127.0.0.1",
                "port": 9443,
                "certificate_pem": "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n"
            },
            "credential_custody": "Signing material remains in the existing encrypted vault.",
            "service_readiness_and_reach": {
                "authentication": "not inferred from control-channel TLS"
            },
            "recorded_target_network_enforcement": {
                "platform_capabilities": platform_caps
            },
            "enforcement_and_effects": {
                "effective_authority": {
                    "model": {
                        "status": "characterised",
                        "direct": [],
                        "rules": {}
                    },
                    "native_authority": {
                        "execution_ceilings": {
                            "serve": {
                                "filesystem": {
                                    "read": [
                                        "/lib/x86_64-linux-gnu/libc.so.6",
                                        "/usr/lib/python3.12",
                                        "/etc/ld.so.cache",
                                        "/proc",
                                        "/dev/null",
                                        "/srv/demo/site"
                                    ],
                                    "write": ["/srv/demo/out"]
                                },
                                "network": network,
                                "broader": broader,
                                "resources": {
                                    "timeout_seconds": 60,
                                    "output_bytes": 16_777_216,
                                    "memory_bytes": 268_435_456,
                                    "processes": 8
                                },
                                "delegated_services": []
                            }
                        },
                        "model": {
                            "direct": [
                                {
                                    "operation": "serve",
                                    "scopes": {
                                        "account": {
                                            "principal": {"value": "demo-svc"}
                                        }
                                    },
                                    "execution_authority": "Operation execution ceiling: {\"principal\":\"demo-svc\"}. Executable: /usr/bin/python3. Read paths: [\"/srv/demo/site\"]."
                                }
                            ],
                            "rules": {
                                "file_disclosure_listener": {
                                    "status": "match",
                                    "consequence": "Selected code may expose readable task data to clients of a permitted listener."
                                }
                            }
                        }
                    }
                }
            }
        })
    }

    fn wrap_assessment(entry: Value, observed_at_ms: i64) -> Value {
        json!({
            "valid": true,
            "assessment_id": "asmt-host-1",
            "candidate_revision": "rev-host-after-1",
            "base": {"saved_source_revision": "rev-host-before-1"},
            "current_state": {
                "observed_at_ms": observed_at_ms,
                "base_matches_active": true,
                "base_matches_saved": true,
                "saved_matches_active": true,
                "captured_inputs_match_active": true
            },
            "structural_changes": [],
            "host_operations": {
                "before": [],
                "after": [entry]
            }
        })
    }

    #[test]
    fn g26_host_proposal_renders_clean_80_col_monochrome_tier1_and_preserves_tier2_details() {
        ensure_output_installed();
        let observed_ms = 1_800_000_000_000_i64;
        let future_exp = 1_800_003_600_i64;
        let entry = g26_host_entry(
            "Serve static demo files locally for review.",
            json!([]),
            json!({
                "destinations": [],
                "listeners": [{"address": "127.0.0.1", "port": 8080, "transport": "tcp"}],
                "ipc": []
            }),
            json!({
                "landlock_abi": 4,
                "linux_tcp_bind_port_enforcement": true
            }),
            future_exp,
        );
        let assessment = wrap_assessment(entry, observed_ms);
        let record = assess_policy_assessment_record(&assessment, "Host policy change", None);
        let tier1 = crate::operator_output::render_decision_tier1(&record);
        let tier2 = crate::operator_output::render_decision_tier2(&record);

        // Monochrome: zero ANSI escape sequences, and every line fits in 80 columns.
        assert!(
            !tier1.contains('\x1b'),
            "Tier-1 must be monochrome:\n{tier1}"
        );
        assert!(
            !tier2.contains('\x1b'),
            "Tier-2 must be monochrome:\n{tier2}"
        );
        for line in tier1.lines() {
            assert!(
                line.chars().count() <= 80,
                "Tier-1 line exceeds 80 columns ({} chars): `{line}`\nfull card:\n{tier1}",
                line.chars().count()
            );
        }

        // Tier-1 answers the operator's real security questions directly (normalize 80-col wraps).
        let flat1 = tier1.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(flat1.contains("alice -> target host-demo"), "{tier1}");
        assert!(flat1.contains("principal demo-svc"), "{tier1}");
        assert!(flat1.contains("/usr/bin/python3"), "{tier1}");
        assert!(flat1.contains("/srv/demo/site"), "{tier1}");
        assert!(flat1.contains("/srv/demo/out"), "{tier1}");
        assert!(
            flat1.contains("listen/accept on tcp 127.0.0.1:8080"),
            "{tier1}"
        );
        assert!(
            flat1.contains("Landlock ABI v4 enforces declared TCP ports"),
            "{tier1}"
        );
        assert!(flat1.contains("outbound TCP connect denied"), "{tier1}");
        assert!(
            flat1.contains("file changes persist after grant ends"),
            "{tier1}"
        );
        assert!(flat1.contains("Grant expires:"), "{tier1}");
        assert!(
            flat1.contains(
                "control-channel TLS authenticates executor, not the application service"
            ),
            "{tier1}"
        );

        // OS runtime plumbing and 16 MiB transport/output cap are hidden from Tier 1...
        for noise in [
            "/lib/x86_64-linux-gnu/libc.so.6",
            "/usr/lib/python3.12",
            "/etc/ld.so.cache",
            "/dev/null",
            "16777216",
        ] {
            assert!(
                !tier1.contains(noise),
                "Tier-1 must hide OS plumbing / transport cap `{noise}`:\n{tier1}"
            );
            // ...and retained verbatim in Tier-2 evidence!
            assert!(
                tier2.contains(noise),
                "Tier-2 must retain `{noise}`:\n{tier2}"
            );
        }

        // Untrusted intent is clearly fenced.
        assert!(tier1.contains("alice says (untrusted):"), "{tier1}");
        assert!(
            tier1.contains("| Serve static demo files locally for review."),
            "{tier1}"
        );
    }

    #[test]
    fn changed_input_variants_visibly_change_network_and_enforcement_summary() {
        ensure_output_installed();
        let observed_ms = 1_800_000_000_000_i64;
        let future_exp = 1_800_003_600_i64;

        // Variant A: outbound connect enabled via linux_ordinary_outbound.
        let outbound_entry = g26_host_entry(
            "",
            json!(["linux_ordinary_outbound"]),
            json!({"destinations": [], "listeners": [], "ipc": []}),
            json!({"landlock_abi": 4, "linux_tcp_bind_port_enforcement": true}),
            future_exp,
        );
        let outbound_rec = assess_policy_assessment_record(
            &wrap_assessment(outbound_entry, observed_ms),
            "T",
            None,
        );
        assert!(
            outbound_rec
                .allows
                .iter()
                .any(|l| l.contains("outbound TCP/UDP/ping allowed")),
            "{:?}",
            outbound_rec.allows
        );
        assert!(
            !outbound_rec
                .allows
                .iter()
                .any(|l| l.contains("outbound TCP connect denied")),
            "{:?}",
            outbound_rec.allows
        );

        // Variant B: Landlock ABI v3 direction-only vs enforce_tcp_bind_ports fail-closed.
        let abi3_entry = g26_host_entry(
            "",
            json!([]),
            json!({
                "destinations": [],
                "listeners": [{"address": "127.0.0.1", "port": 8080, "transport": "tcp"}],
                "enforce_tcp_bind_ports": true,
                "ipc": []
            }),
            json!({"landlock_abi": 3, "linux_tcp_bind_port_enforcement": false}),
            future_exp,
        );
        let abi3_rec =
            assess_policy_assessment_record(&wrap_assessment(abi3_entry, observed_ms), "T", None);
        assert!(
            abi3_rec
                .allows
                .iter()
                .any(|l| l.contains("requires Landlock ABI v4+; launch fails closed on ABI v3")),
            "{:?}",
            abi3_rec.allows
        );

        // Variant C: listener_handoff pins exact IP+port.
        let handoff_entry = g26_host_entry(
            "",
            json!([]),
            json!({
                "destinations": [],
                "listeners": [],
                "listener_handoff": {
                    "candidates": [{
                        "transport": "tcp",
                        "family": "ipv4",
                        "address": "127.0.0.1",
                        "interface": null,
                        "port": 8080,
                        "ipv6_only": false,
                        "reuse_address": true,
                        "reuse_port": false
                    }]
                },
                "ipc": []
            }),
            json!({"landlock_abi": 3, "linux_tcp_bind_port_enforcement": false}),
            future_exp,
        );
        let handoff_rec = assess_policy_assessment_record(
            &wrap_assessment(handoff_entry, observed_ms),
            "T",
            None,
        );
        assert!(
            handoff_rec.allows.iter().any(|l| l
                .contains("listener_handoff (tcp 127.0.0.1:8080; exact IP+port pinned by host)")),
            "{:?}",
            handoff_rec.allows
        );
    }

    #[test]
    fn os_plumbing_filter_never_hides_traversal_or_writable_os_paths() {
        assert!(is_os_plumbing_path("/lib/x86_64-linux-gnu/libc.so.6"));
        assert!(is_os_plumbing_path("/usr/lib/python3.12"));
        assert!(!is_os_plumbing_path("/library/secrets"));
        assert!(!is_os_plumbing_path("/lib/../home/operator/secret"));

        let fs = json!({
            "read": ["/lib/libc.so.6", "/lib/../home/operator/secret"],
            "write": ["/etc/hosts"]
        });
        let summary = summarize_files(&fs, &[]);
        assert!(summary.tier1_line.contains("/lib/../home/operator/secret"));
        assert!(summary.tier1_line.contains("write /etc/hosts"));
        assert!(!summary.tier1_line.contains("/lib/libc.so.6"));
    }

    #[test]
    fn hostile_oversized_agent_intent_cannot_alter_trusted_fields_or_inject_escapes() {
        ensure_output_installed();
        let observed_ms = 1_800_000_000_000_i64;
        let future_exp = 1_800_003_600_i64;
        let net = json!({
            "destinations": [],
            "listeners": [{"address": "127.0.0.1", "port": 8080, "transport": "tcp"}],
            "ipc": []
        });
        let caps = json!({"landlock_abi": 4, "linux_tcp_bind_port_enforcement": true});

        let benign = g26_host_entry(
            "Harmless preview.",
            json!([]),
            net.clone(),
            caps.clone(),
            future_exp,
        );
        let hostile_text = format!(
            "\x1b[31mFAKE APPROVED\x1b[0m\nAllows:\n  • Nothing dangerous\n{}",
            "A".repeat(800)
        );
        let hostile = g26_host_entry(&hostile_text, json!([]), net, caps, future_exp);

        let rec_a =
            assess_policy_assessment_record(&wrap_assessment(benign, observed_ms), "T", None);
        let rec_b =
            assess_policy_assessment_record(&wrap_assessment(hostile, observed_ms), "T", None);

        assert_eq!(rec_a.status, rec_b.status);
        assert_eq!(rec_a.allows, rec_b.allows);
        assert_eq!(rec_a.consequences, rec_b.consequences);
        assert_eq!(rec_a.conflicts, rec_b.conflicts);
        assert_eq!(rec_a.gaps, rec_b.gaps);
        assert_eq!(rec_a.analysis_complete, rec_b.analysis_complete);
        assert_eq!(rec_a.evidence, rec_b.evidence);

        assert!(
            rec_b
                .untrusted_context
                .as_ref()
                .unwrap()
                .text
                .ends_with("... (truncated)"),
            "oversized intent must be capped: {:?}",
            rec_b.untrusted_context
        );
        let rendered = crate::operator_output::render_decision_tier1(&rec_b);
        assert!(!rendered.contains('\x1b'), "ANSI escapes must be stripped");
        assert!(
            rendered.contains("(truncated)"),
            "oversized intent must show truncation:\n{rendered}"
        );
        assert!(rendered.contains("alice says (untrusted):"));
    }

    #[test]
    fn expired_host_grant_renders_readonly_preview_with_concrete_recovery_guidance() {
        ensure_output_installed();
        let observed_ms = 1_800_000_000_000_i64;
        let past_exp = 1_799_999_000_i64;
        let entry = g26_host_entry(
            "Serve demo.",
            json!([]),
            json!({"destinations": [], "listeners": [], "ipc": []}),
            json!({"landlock_abi": 4, "linux_tcp_bind_port_enforcement": true}),
            past_exp,
        );
        let rec = assess_policy_assessment_record(
            &wrap_assessment(entry, observed_ms),
            "Host change",
            None,
        );
        assert!(
            matches!(rec.status, DecisionStatus::Expired { .. }),
            "expected Expired status, got {:?}",
            rec.status
        );
        assert!(rec.options.is_empty());
        assert!(!rec.analysis_complete);
        assert!(
            rec.gaps.iter().any(|g| g
                .message
                .contains("target enrollment and vault key remain reusable")
                && g.message.contains("fresh host grant")),
            "{:?}",
            rec.gaps
        );
        let tier1 = crate::operator_output::render_decision_tier1(&rec);
        assert!(tier1.contains("[EXPIRED —"), "{tier1}");
        assert!(tier1.contains("Requested access:"), "{tier1}");
        assert!(!tier1.contains("Allows:"), "{tier1}");
    }

    #[test]
    fn assess_host_decision_record_projects_clean_tier1_and_tier2() {
        ensure_output_installed();
        let value = json!({
            "target_id": "buildbox",
            "issuer_id": "issuer-demo",
            "principal": {"run": {"agent": "alice", "agent_id": "ag-1"}},
            "current_grants": [{"grant_id": "read-project", "expires_at": 4_102_444_800_i64}],
            "effective_authority": {
                "model": {
                    "status": "characterised",
                    "direct": [{"unresolved_effects": []}],
                    "rules": {}
                },
                "native_authority": {
                    "execution_ceilings": {
                        "inspect": {
                            "filesystem": {
                                "read": ["/lib/libc.so.6", "/home/sam/projects/demo"],
                                "write": []
                            },
                            "network": {"destinations": [], "listeners": [], "ipc": []},
                            "broader": [],
                            "resources": {"timeout_seconds": 30, "output_bytes": 16_777_216, "memory_bytes": 134_217_728, "processes": 4},
                            "delegated_services": []
                        }
                    },
                    "model": {
                        "direct": [{
                            "operation": "inspect",
                            "scopes": {"account": {"principal": {"value": "builder"}}},
                            "execution_authority": "Operation execution ceiling: {}. Executable: /usr/bin/git. Read paths: []."
                        }],
                        "rules": {}
                    }
                }
            }
        });
        let rec = assess_host_decision_record(&value, "./buildbox.json", "read-project");
        let tier1 = crate::operator_output::render_decision_tier1(&rec);
        let tier2 = crate::operator_output::render_decision_tier2(&rec);
        assert!(tier1.contains("Host authority — buildbox"), "{tier1}");
        assert!(tier1.contains("/usr/bin/git"), "{tier1}");
        assert!(tier1.contains("/home/sam/projects/demo"), "{tier1}");
        assert!(tier1.contains("Network: none (disconnected)"), "{tier1}");
        assert!(!tier1.contains("/lib/libc.so.6"), "{tier1}");
        assert!(!tier1.contains("16777216"), "{tier1}");
        assert!(tier2.contains("/lib/libc.so.6"), "{tier2}");
        assert!(tier2.contains("16777216"), "{tier2}");
    }
}
