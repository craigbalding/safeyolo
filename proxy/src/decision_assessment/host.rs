//! Shared host-execution authority projection onto `DecisionRecord`.
//!
//! Used by `policy_change` (`host_operations` diff), per-invocation `host_operation`
//! approvals, and offline `safeyolo services assess-host` so every host-authority
//! review surface speaks one concrete, honest Tier-1/Tier-2 vocabulary.

use std::collections::{BTreeMap, BTreeSet};

use safeyolo_audit_log::strip_terminal_escapes;
use safeyolo_operator_cli::decision_record::{
    AssessmentGap, ComposedConsequence, DecisionEvidence, DecisionRecord, DecisionStatus,
    DecisionSubject, EvidenceSection, GapKind, MODEL_VERSION, PrincipalRef, UntrustedContext,
};
use serde_json::{Value, json};

use super::now_rfc3339;
use super::policy_diff::{format_timestamp_ms, sanitize_line};

pub(crate) const MAX_UNTRUSTED_INTENT_CHARS: usize = 400;
pub(crate) const MAX_UNTRUSTED_INTENT_LINES: usize = 6;

/// Strictly safe loader/shared-library/public-trust Unix prefixes.
/// Sensitive directories such as `/etc/ssl/private`, `/proc`, `/sys`, `/dev`,
/// `/etc/passwd`, and `/etc/hosts` are intentionally excluded so they are never
/// hidden from Tier 1.
const UNIX_OS_PLUMBING_PREFIXES: &[&str] = &[
    "/lib",
    "/lib32",
    "/lib64",
    "/usr/lib",
    "/usr/lib32",
    "/usr/lib64",
    "/usr/libexec",
    "/System/Library",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/ssl/certs",
    "/etc/ssl/cert.pem",
    "/etc/ca-certificates",
    "/etc/localtime",
    "/etc/terminfo",
];

const UNIX_BENIGN_EXACT_DEVICES: &[&str] =
    &["/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"];

const WINDOWS_OS_PLUMBING_PREFIXES: &[&str] = &[
    "c:\\windows\\system32",
    "c:\\windows\\syswow64",
    "c:\\windows\\winsxs",
    "c:\\windows\\globalization",
];

const WINDOWS_SENSITIVE_SUBPATHS: &[&str] = &[
    "c:\\windows\\system32\\config",
    "c:\\windows\\system32\\drivers\\etc",
];

fn normalize_separators(path: &str, sep: char) -> String {
    let mut out = String::with_capacity(path.len());
    let mut prev_sep = false;
    for ch in path.chars() {
        let mapped = if ch == '/' || ch == '\\' { sep } else { ch };
        if mapped == sep {
            if !prev_sep {
                out.push(sep);
                prev_sep = true;
            }
        } else {
            out.push(mapped);
            prev_sep = false;
        }
    }
    if out.len() > 1 && out.ends_with(sep) {
        out.pop();
    }
    out
}

fn path_matches_prefix(normalized: &str, prefix: &str, sep: char) -> bool {
    normalized == prefix
        || normalized
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with(sep))
}

/// Returns `true` when `raw_path` is strictly safe OS runtime/loader/public-trust
/// plumbing that should be omitted from Tier-1 scannable summaries (and retained
/// verbatim in Tier-2 evidence and JSON). Paths containing `..` traversal segments
/// or sensitive subtrees (`/etc/ssl/private`, `/proc`, `/dev/mem`,
/// `C:\Windows\System32\config\SAM`, etc.) are never treated as OS plumbing.
pub(crate) fn is_os_plumbing_path(raw_path: &str) -> bool {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.split(['/', '\\']).any(|segment| segment == "..") {
        return false;
    }
    let unix = normalize_separators(trimmed, '/');
    if UNIX_BENIGN_EXACT_DEVICES.contains(&unix.as_str()) {
        return true;
    }
    if UNIX_OS_PLUMBING_PREFIXES
        .iter()
        .any(|prefix| path_matches_prefix(&unix, prefix, '/'))
    {
        return true;
    }
    let win = normalize_separators(trimmed, '\\').to_ascii_lowercase();
    if WINDOWS_SENSITIVE_SUBPATHS
        .iter()
        .any(|sensitive| path_matches_prefix(&win, sensitive, '\\'))
    {
        return false;
    }
    WINDOWS_OS_PLUMBING_PREFIXES
        .iter()
        .any(|prefix| path_matches_prefix(&win, prefix, '\\'))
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
    // Writable OS paths are security-relevant and must never be hidden in Tier 1.
    let visible_writes = all_writes;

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

fn format_handoff_candidates(handoff: &Value) -> (String, bool) {
    let items = handoff["candidates"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut exact_ip_and_port = !items.is_empty();
    let candidates: Vec<String> = items
        .iter()
        .map(|c| {
            let transport = sanitize_line(c["transport"].as_str().unwrap_or("tcp"));
            let port_num = c["port"].as_u64();
            let port = match port_num {
                Some(0) => {
                    exact_ip_and_port = false;
                    "ephemeral".to_owned()
                }
                Some(p) => p.to_string(),
                None => {
                    exact_ip_and_port = false;
                    "?".into()
                }
            };
            let target = match c["address"].as_str() {
                Some(addr) if !addr.is_empty() => sanitize_line(addr),
                _ => {
                    exact_ip_and_port = false;
                    c["interface"]
                        .as_str()
                        .map(|iface| format!("iface {}", sanitize_line(iface)))
                        .unwrap_or_else(|| "?".into())
                }
            };
            format!("{transport} {target}:{port}")
        })
        .collect();
    if candidates.is_empty() {
        ("selected socket".into(), false)
    } else {
        (candidates.join(", "), exact_ip_and_port)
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
        let (formatted, exact_pinned) = format_handoff_candidates(handoff);
        let pinning = if exact_pinned {
            "exact IP+port pinned by host"
        } else {
            "socket bound by host before launch"
        };
        parts.push(format!(
            "listen via host-bound listener handoff ({formatted}; {pinning})"
        ));
        tier2_lines.push(format!(
            "Host-bound listener handoff: {formatted} ({pinning})"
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
        } else if tcp_enforced && !ordinary_outbound {
            let abi = landlock_abi
                .map(|v| format!(" ABI v{v}"))
                .unwrap_or_default();
            format!(
                " (Landlock{abi} enforces declared TCP ports; IP pinning needs host-bound listener handoff)"
            )
        } else if tcp_enforced && ordinary_outbound {
            " (Landlock TCP bind port filter disabled while ordinary outbound is allowed)".into()
        } else if let Some(abi) = landlock_abi {
            if enforce_tcp_bind_ports {
                format!(" (requires Landlock ABI v4+; launch fails closed on ABI v{abi})")
            } else {
                format!(" (Landlock ABI v{abi}: direction-only, TCP port not kernel-enforced)")
            }
        } else if enforce_tcp_bind_ports {
            " (requires kernel TCP bind port enforcement; target enforcement unverified)".into()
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
        let dest_note = if broader_net_ipc {
            " (destination host/IP selectors not kernel-pinned under broader network/IPC)"
        } else {
            ""
        };
        parts.push(format!(
            "outbound connect to {}{dest_note}",
            destinations.join(", ")
        ));
        tier2_lines.push(format!(
            "Outbound destinations: {}{dest_note}",
            destinations.join(", ")
        ));
    } else if broader_net_ipc {
        parts.push(
            "broader network/IPC (account permissions may apply; outbound connect not proven denied)"
                .into(),
        );
        tier2_lines.push(
            "Broader exception: network_ipc (empty destinations do not prove disconnected Windows execution)"
                .into(),
        );
    } else if has_listener || !ipc.is_empty() {
        parts.push("outbound TCP connect denied".into());
        tier2_lines.push("Outbound TCP connect: denied".into());
    }

    if !ipc.is_empty() {
        parts.push(format!("local IPC ({})", ipc.join(", ")));
        tier2_lines.push(format!("Local IPC: {}", ipc.join(", ")));
    }
    if broader_net_ipc && (ordinary_outbound || !destinations.is_empty()) {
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

/// Surface remaining `BroaderBound` exceptions (`delegated_services`, `registry`,
/// `process_visibility`, `memory`, `processes`, `executor_restart`) and concrete
/// `delegated_services` entries in plain English for Tier 1 and Tier 2.
pub(crate) fn summarize_broader_and_delegated(
    broader: &[&str],
    delegated: &Value,
) -> (Vec<String>, Vec<String>) {
    let mut tier1 = Vec::new();
    let mut tier2 = Vec::new();

    let mut extra_bounds = Vec::new();
    for bound in broader {
        let label = match *bound {
            "delegated_services" => {
                Some("broader delegated services (account-accessible services)")
            }
            "registry" => Some("Windows registry access"),
            "process_visibility" => Some("shared host PID namespace"),
            "memory" => Some("unbounded/polled memory"),
            "processes" => Some("polled process limit"),
            "executor_restart" => Some("survives executor restart"),
            // Handled directly by summarize_files / summarize_network:
            "filesystem" | "network_ipc" | "linux_ordinary_outbound" => None,
            other => {
                extra_bounds.push(sanitize_line(other));
                None
            }
        };
        if let Some(label) = label {
            extra_bounds.push(label.to_owned());
        }
    }
    if !extra_bounds.is_empty() {
        tier1.push(format!("Broader bounds: {}", extra_bounds.join("; ")));
        tier2.push(format!("Broader bounds (all): {}", broader.join(", ")));
    }

    if let Some(items) = delegated.as_array().filter(|arr| !arr.is_empty()) {
        let mut short_list = Vec::new();
        for item in items {
            let svc = sanitize_line(item["service"].as_str().unwrap_or("?"));
            let cap = sanitize_line(item["capability"].as_str().unwrap_or("?"));
            let resources: Vec<String> = item["resources"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(sanitize_line)
                .collect();
            short_list.push(format!("{svc}/{cap}"));
            if resources.is_empty() {
                tier2.push(format!("Delegated service: {svc}/{cap}"));
            } else {
                tier2.push(format!(
                    "Delegated service: {svc}/{cap} (resources: {})",
                    resources.join(", ")
                ));
            }
        }
        tier1.push(format!("Delegated services: {}", short_list.join(", ")));
    }

    (tier1, tier2)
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
    for section in [
        &entry["enforcement_and_effects"]["effective_authority"],
        &entry["enforcement_and_effects"]["standing_potential_authority"],
        &entry["enforcement_and_effects"]["full_proposed_authority"],
    ] {
        extract_executables_from_effective(section, &mut found);
    }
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

fn push_resource_bounds_tier2(tier2_lines: &mut Vec<String>, op_label: &str, resources: &Value) {
    let Some(res) = resources.as_object() else {
        return;
    };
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
            "  Operation {op_label} resource bounds: {}",
            res_parts.join(", ")
        ));
    }
}

#[allow(clippy::too_many_arguments)]
fn project_ceilings_map(
    ceilings: &serde_json::Map<String, Value>,
    executables: &BTreeMap<String, String>,
    platform_caps: Option<&Value>,
    binding_prefix: &str,
    label_prefix: &str,
    skip_ops: &BTreeSet<String>,
    include_tier1: bool,
    tier1_allows: &mut Vec<String>,
    tier2_lines: &mut Vec<String>,
    any_writes: &mut bool,
    any_listener: &mut bool,
) {
    let mut op_names: Vec<&String> = ceilings
        .keys()
        .filter(|name| !skip_ops.contains(name.as_str()))
        .collect();
    op_names.sort();
    let multi_op = op_names.len() > 1 || !label_prefix.is_empty();
    for op_name in op_names {
        let ceiling = &ceilings[op_name];
        let op_clean = sanitize_line(op_name);
        let prefix = match (multi_op, binding_prefix.is_empty(), label_prefix.is_empty()) {
            (false, _, true) => String::new(),
            (_, true, true) => format!("{op_clean} — "),
            (_, false, true) => format!("{binding_prefix}/{op_clean} — "),
            (_, true, false) => format!("{label_prefix} ({op_clean}) — "),
            (_, false, false) => format!("{label_prefix} ({binding_prefix}/{op_clean}) — "),
        };
        let broader: Vec<&str> = ceiling["broader"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();

        if let Some(exec) = executables.get(&op_clean) {
            if include_tier1 {
                tier1_allows.push(format!("{prefix}Executable: {exec}"));
            }
            tier2_lines.push(format!("  Operation {op_clean} executable: {exec}"));
        }

        let files = summarize_files(&ceiling["filesystem"], &broader);
        *any_writes |= files.has_writes;
        if include_tier1 {
            tier1_allows.push(format!("{prefix}{}", files.tier1_line));
        }
        for line in files.tier2_lines {
            tier2_lines.push(format!("  Operation {op_clean}: {line}"));
        }

        let net = summarize_network(&ceiling["network"], &broader, platform_caps);
        *any_listener |= net.has_listener;
        if include_tier1 {
            tier1_allows.push(format!("{prefix}{}", net.tier1_line));
        }
        for line in net.tier2_lines {
            tier2_lines.push(format!("  Operation {op_clean}: {line}"));
        }

        let (extra_t1, extra_t2) =
            summarize_broader_and_delegated(&broader, &ceiling["delegated_services"]);
        if include_tier1 {
            for line in extra_t1 {
                tier1_allows.push(format!("{prefix}{line}"));
            }
        }
        for line in extra_t2 {
            tier2_lines.push(format!("  Operation {op_clean}: {line}"));
        }

        // Resource/output caps (such as the 16 MiB transport/output limit) stay in Tier 2.
        push_resource_bounds_tier2(tier2_lines, &op_clean, &ceiling["resources"]);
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
    let eff_ceilings = entry["enforcement_and_effects"]["effective_authority"]["native_authority"]
        ["execution_ceilings"]
        .as_object();
    let standing_ceilings = entry["enforcement_and_effects"]["standing_potential_authority"]
        ["native_authority"]["execution_ceilings"]
        .as_object();

    let mut tier1_allows = vec![header_line.clone()];
    let mut watch_out = Vec::new();
    let mut tier2_lines = vec![header_line];

    let mut any_writes = false;
    let mut any_listener = false;
    let mut seen_ops = BTreeSet::new();

    if let Some(ceilings) = eff_ceilings {
        project_ceilings_map(
            ceilings,
            &executables,
            platform_caps,
            &binding,
            "",
            &seen_ops,
            include_tier1_details,
            &mut tier1_allows,
            &mut tier2_lines,
            &mut any_writes,
            &mut any_listener,
        );
        seen_ops.extend(ceilings.keys().cloned());
    } else {
        for (op_name, exec) in &executables {
            if include_tier1_details {
                tier1_allows.push(format!("Executable ({op_name}): {exec}"));
            }
            tier2_lines.push(format!("  Operation {op_name} executable: {exec}"));
        }
    }

    if let Some(standing) = standing_ceilings {
        project_ceilings_map(
            standing,
            &executables,
            platform_caps,
            &binding,
            "Standing family ceiling",
            &seen_ops,
            include_tier1_details,
            &mut tier1_allows,
            &mut tier2_lines,
            &mut any_writes,
            &mut any_listener,
        );
    }

    if let Some(families) = entry["enforcement_and_effects"]["future_family_ceilings"]
        .as_array()
        .filter(|arr| !arr.is_empty())
    {
        let names: Vec<String> = families
            .iter()
            .filter_map(|f| {
                f["family"]
                    .as_str()
                    .or_else(|| f["pattern"].as_str())
                    .or_else(|| f.as_str())
                    .map(sanitize_line)
            })
            .collect();
        if !names.is_empty() {
            tier2_lines.push(format!(
                "  Standing future family ceilings: {}",
                names.join(", ")
            ));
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
    let mut unix_control_channel = false;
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
            unix_control_channel = true;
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
    if any_listener && (https_control_channel || unix_control_channel || tls_not_app_auth) {
        let channel = if https_control_channel {
            "control-channel TLS"
        } else if unix_control_channel {
            "control-channel Unix socket"
        } else {
            "control-channel transport"
        };
        watch_out.push(format!(
            "Host binding {binding} ({target}): {channel} authenticates executor, not the application service"
        ));
    }

    HostBindingProjection {
        tier1_allows,
        watch_out,
        tier2_lines,
    }
}

/// Return added or modified `host_operations.after` entries from a policy assessment.
pub(crate) fn changed_host_after_entries(assessment: &Value) -> Vec<&Value> {
    let before: BTreeMap<String, &Value> = assessment["host_operations"]["before"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| Some((sanitize_line(e["binding"].as_str()?), e)))
        .collect();
    assessment["host_operations"]["after"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|after| {
            let Some(name) = after["binding"].as_str().map(sanitize_line) else {
                return true;
            };
            before.get(&name) != Some(after)
        })
        .collect()
}

/// Detect any added or changed `host_operations.after` entry whose
/// `full_grant.expires_at` is at or before `now_secs`. Returns the earliest expiry
/// timestamp and affected binding names.
pub(crate) fn changed_expired_host_grants(
    assessment: &Value,
    now_secs: i64,
) -> Option<(i64, Vec<String>)> {
    let mut earliest: Option<i64> = None;
    let mut names = Vec::new();
    for entry in changed_host_after_entries(assessment) {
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

fn format_intent_value(raw: &Value) -> Option<String> {
    match raw {
        Value::String(text) => {
            let trimmed = text.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        Value::Object(map) => {
            let fields = [
                ("Outcome", "outcome"),
                ("Service", "service_function"),
                ("Audience", "audience"),
                ("Data/functions", "data_and_functions"),
                ("Authentication", "authentication"),
                ("Lifetime", "lifetime"),
            ];
            let mut lines = Vec::new();
            for (label, key) in fields {
                if let Some(val) = map.get(key).and_then(Value::as_str) {
                    let trimmed = val.trim();
                    if !trimmed.is_empty() {
                        lines.push(format!("{label}: {trimmed}"));
                    }
                }
            }
            if lines.is_empty() {
                None
            } else {
                Some(lines.join("\n"))
            }
        }
        _ => None,
    }
}

/// Extract caller-supplied `agent_interpretation_of_intent` from ADDED/CHANGED
/// `host_operations.after` entries strictly as fenced `UntrustedContext`, stripped
/// of terminal escapes and bounded in both line count and character count.
/// Never consulted when computing trusted authority fields.
pub(crate) fn extract_host_untrusted_intent(
    changed_entries: &[&Value],
) -> Option<UntrustedContext> {
    let mut speaker: Option<String> = None;
    let mut blocks = Vec::new();
    for entry in changed_entries {
        let Some(formatted) = format_intent_value(&entry["agent_interpretation_of_intent"]) else {
            continue;
        };
        if speaker.is_none() {
            speaker = entry["principal"]["run"]["agent"]
                .as_str()
                .or_else(|| entry["principal"]["agent"].as_str())
                .map(sanitize_line)
                .filter(|s| !s.is_empty());
        }
        blocks.push(formatted);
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

/// Strip terminal escape sequences first, then bound untrusted text by BOTH
/// `MAX_UNTRUSTED_INTENT_LINES` and `max_chars` so hostile vertical or horizontal
/// payloads cannot push trusted Tier-1 lines off screen or swallow the truncation
/// marker inside an unterminated OSC sequence.
pub(crate) fn truncate_untrusted(text: &str, max_chars: usize) -> String {
    let stripped = strip_terminal_escapes(text);
    let mut kept_lines = Vec::new();
    let mut truncated = false;
    for raw_line in stripped.lines() {
        if kept_lines.len() >= MAX_UNTRUSTED_INTENT_LINES {
            truncated = true;
            break;
        }
        kept_lines.push(raw_line);
    }
    let joined = kept_lines.join("\n");
    let char_count = joined.chars().count();
    if char_count > max_chars {
        let prefix: String = joined.chars().take(max_chars).collect();
        format!("{prefix}... (truncated)")
    } else if truncated {
        format!("{joined}\n... (truncated)")
    } else {
        joined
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
    let selected_current_grant = value["current_grants"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|g| g["grant_id"].as_str() == Some(grant));
    let grant_expires = value["proposed_grant"]["expires_at"]
        .as_i64()
        .or_else(|| selected_current_grant.and_then(|g| g["expires_at"].as_i64()));
    let selected_grant_inactive =
        value["proposed_grant"].is_null() && selected_current_grant.is_none();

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
        None if selected_grant_inactive => (
            DecisionStatus::Expired {
                ended_at: "selected grant inactive or expired".into(),
            },
            "inactive / expired".into(),
        ),
        None => (DecisionStatus::Pending, "offline assessment".into()),
    };

    let effective = &value["effective_authority"];
    let mut executables = BTreeMap::new();
    for section in [
        effective,
        &value["standing_potential_authority"],
        &value["full_proposed_authority"],
    ] {
        extract_executables_from_effective(section, &mut executables);
    }

    let mut allows = Vec::new();
    let mut tier2_ops = Vec::new();
    let mut any_writes = false;
    let mut any_listener = false;
    let mut target_principal: Option<PrincipalRef> = None;
    let mut seen_ops = BTreeSet::new();

    if let Some(operations) = effective["native_authority"]["execution_ceilings"].as_object() {
        project_ceilings_map(
            operations,
            &executables,
            None,
            "",
            "",
            &seen_ops,
            true,
            &mut allows,
            &mut tier2_ops,
            &mut any_writes,
            &mut any_listener,
        );
        seen_ops.extend(operations.keys().cloned());
    }
    if let Some(proposed_ops) =
        value["full_proposed_authority"]["native_authority"]["execution_ceilings"].as_object()
    {
        project_ceilings_map(
            proposed_ops,
            &executables,
            None,
            "",
            "Proposed (beyond current ceiling)",
            &seen_ops,
            true,
            &mut allows,
            &mut tier2_ops,
            &mut any_writes,
            &mut any_listener,
        );
        seen_ops.extend(proposed_ops.keys().cloned());
    }
    if let Some(standing_ops) =
        value["standing_potential_authority"]["native_authority"]["execution_ceilings"].as_object()
    {
        project_ceilings_map(
            standing_ops,
            &executables,
            None,
            "",
            "Standing family ceiling",
            &seen_ops,
            true,
            &mut allows,
            &mut tier2_ops,
            &mut any_writes,
            &mut any_listener,
        );
    }

    // Extract target execution principal if present on direct model entries.
    for section in [
        effective,
        &value["full_proposed_authority"],
        &value["standing_potential_authority"],
    ] {
        for direct in section["native_authority"]["model"]["direct"]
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
        if target_principal.is_some() {
            break;
        }
    }

    let declared_persistent: BTreeSet<String> = effective["model"]["direct"]
        .as_array()
        .into_iter()
        .flatten()
        .chain(
            value["full_proposed_authority"]["model"]["direct"]
                .as_array()
                .into_iter()
                .flatten(),
        )
        .flat_map(|d| d["persistent_effects"].as_array().into_iter().flatten())
        .filter_map(Value::as_str)
        .map(sanitize_line)
        .filter(|s| !s.is_empty())
        .collect();
    if any_writes || !declared_persistent.is_empty() {
        let suffix = if declared_persistent.is_empty() {
            String::new()
        } else {
            format!(
                " ({})",
                declared_persistent
                    .into_iter()
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        allows.push(format!(
            "Persistence: changes persist after grant ends{suffix}; expiry does not stop admitted jobs"
        ));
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
        (
            "Proposed",
            &value["full_proposed_authority"]["native_authority"]["model"]["rules"],
        ),
        (
            "Standing",
            &value["standing_potential_authority"]["model"]["rules"],
        ),
        (
            "Standing",
            &value["standing_potential_authority"]["native_authority"]["model"]["rules"],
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
                    let headline = match label {
                        "Proposed" => format!("Full proposed grant: {text}"),
                        "Standing" => format!("Standing family ceiling: {text}"),
                        _ => text,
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
    if selected_grant_inactive {
        analysis_complete = false;
        gaps.push(AssessmentGap {
            kind: GapKind::Other,
            message: format!(
                "Selected grant \"{grant_label}\" is inactive or expired; target enrollment stays reusable, but a fresh grant is required."
            ),
        });
    } else if matches!(status, DecisionStatus::Expired { .. }) {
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
        .chain(
            value["full_proposed_authority"]["model"]["direct"]
                .as_array()
                .into_iter()
                .flatten(),
        )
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

    let mut known_history_lines = Vec::new();
    if let Some(history) = effective["known_persistent_effects"]
        .as_array()
        .filter(|arr| !arr.is_empty())
    {
        for effect in history {
            let effs: Vec<String> = effect["effects"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(sanitize_line)
                .collect();
            let at = effect["observed_at"]
                .as_str()
                .map(sanitize_line)
                .unwrap_or_else(|| "unknown time".into());
            let scope = sanitize_line(&effect["scopes"].to_string());
            let line = format!(
                "Recorded persistent effect ({at}): {} [{}]",
                effs.join(", "),
                scope
            );
            known_history_lines.push(line.clone());
            consequences.push(ComposedConsequence {
                headline: format!("Recorded prior persistent effect: {}", effs.join(", ")),
                detail: Some(line),
                chain: vec![target_id.clone(), "known_persistent_effects".into()],
                rule_id: None,
            });
        }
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
    if !known_history_lines.is_empty() {
        extra_sections.push(EvidenceSection {
            heading: "Recorded persistent effects".into(),
            lines: known_history_lines,
        });
    }
    if let Some(alts) = effective["alternatives"].as_object()
        && !alts.is_empty()
    {
        let mut alt_lines = Vec::new();
        for (id, alt) in alts {
            let steps: Vec<String> = alt["steps"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|s| s["operation"].as_str().map(sanitize_line))
                .collect();
            let prereqs: Vec<String> = alt["prerequisites"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(sanitize_line)
                .collect();
            let desc = if !steps.is_empty() {
                format!("steps: {}", steps.join(" -> "))
            } else if !prereqs.is_empty() {
                prereqs.join("; ")
            } else {
                "narrower host alternative".into()
            };
            alt_lines.push(format!("{}: {desc}", sanitize_line(id)));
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
        intent: Value,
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
            "structural_changes": [
                {"path": ["host_bindings", "demo-web"], "change": "added", "before": null, "after": {"target_id": "host-demo"}},
                {"path": ["host_catalogues", "demo-pkg"], "change": "added", "before": null, "after": {"name": "demo-pkg"}},
                {"path": ["hosts", "host-demo.invalid", "rules"], "change": "added", "before": null, "after": [{"action": "gateway:request", "resource": "host-demo:/v1/host-execution/invoke", "effect": "allow"}]}
            ],
            "host_operations": {
                "before": [],
                "after": [entry]
            }
        })
    }

    #[test]
    fn g26_host_proposal_renders_clean_80_col_monochrome_tier1_with_task_intent_and_no_truncation()
    {
        ensure_output_installed();
        let observed_ms = 4_102_444_800_000_i64;
        let future_exp = 4_102_448_400_i64;
        let real_task_intent = json!({
            "outcome": "Serve static demo files locally for review.",
            "service_function": "Read-only HTTP preview server",
            "audience": "Local operator only",
            "data_and_functions": "Demo HTML under /srv/demo/site",
            "authentication": "None (loopback preview)",
            "lifetime": "1 hour"
        });
        let entry = g26_host_entry(
            real_task_intent,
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
        assert!(
            flat1.contains("Grant expires:"),
            "Grant expires must not be truncated by structural changes:\n{tier1}"
        );
        assert!(
            flat1.contains(
                "control-channel TLS authenticates executor, not the application service"
            ),
            "{tier1}"
        );
        assert!(
            !flat1.contains("listener_handoff"),
            "Tier-1 must not leak snake_case listener_handoff:\n{tier1}"
        );

        for noise in [
            "/lib/x86_64-linux-gnu/libc.so.6",
            "/usr/lib/python3.12",
            "/etc/ld.so.cache",
            "/dev/null",
            "16777216",
        ] {
            assert!(
                !tier1.contains(noise),
                "Tier-1 must hide `{noise}`:\n{tier1}"
            );
            assert!(
                tier2.contains(noise),
                "Tier-2 must retain `{noise}`:\n{tier2}"
            );
        }

        // Real TaskIntent JSON object is rendered strictly inside the untrusted fence.
        assert!(tier1.contains("alice says (untrusted):"), "{tier1}");
        assert!(
            flat1.contains("Outcome: Serve static demo files locally for review."),
            "{tier1}"
        );
    }

    #[test]
    fn os_plumbing_filter_never_hides_sensitive_host_paths_or_traversal() {
        assert!(is_os_plumbing_path("/lib/x86_64-linux-gnu/libc.so.6"));
        assert!(is_os_plumbing_path("/usr/lib/python3.12"));
        assert!(is_os_plumbing_path("/etc/ssl/certs/ca-certificates.crt"));
        assert!(is_os_plumbing_path("/dev/null"));
        assert!(is_os_plumbing_path("C:\\Windows\\System32\\kernel32.dll"));

        // High-sensitivity paths MUST NEVER be classified as OS plumbing (B1).
        for sensitive in [
            "/etc/ssl/private/server.key",
            "/etc/ssl",
            "/proc/self/environ",
            "/proc",
            "/sys/firmware/efi/efivars",
            "/dev/mem",
            "/dev/sda",
            "/dev/shm",
            "/etc/passwd",
            "/etc/hosts",
            "/library/secrets",
            "/lib/../home/operator/secret",
            "C:\\Windows\\System32\\config\\SAM",
            "C:\\Windows\\System32\\\\config\\SECURITY",
            "C:/Windows/System32/drivers/etc/hosts",
        ] {
            assert!(
                !is_os_plumbing_path(sensitive),
                "sensitive path `{sensitive}` must NEVER be treated as OS plumbing"
            );
        }

        let fs = json!({
            "read": ["/lib/libc.so.6", "/etc/ssl/private/server.key", "/proc/self/environ"],
            "write": ["/etc/hosts"]
        });
        let summary = summarize_files(&fs, &[]);
        assert!(summary.tier1_line.contains("/etc/ssl/private/server.key"));
        assert!(summary.tier1_line.contains("/proc/self/environ"));
        assert!(summary.tier1_line.contains("write /etc/hosts"));
        assert!(!summary.tier1_line.contains("/lib/libc.so.6"));
    }

    #[test]
    fn windows_broader_network_ipc_never_falsely_claims_outbound_denied_and_surfaces_all_broader_bounds()
     {
        let net = summarize_network(
            &json!({"destinations": [], "listeners": [], "ipc": []}),
            &["network_ipc"],
            None,
        );
        assert!(
            !net.tier1_line.contains("outbound TCP connect denied"),
            "Windows/network_ipc must NEVER claim outbound denied: {}",
            net.tier1_line
        );
        assert!(
            net.tier1_line
                .contains("outbound connect not proven denied"),
            "{}",
            net.tier1_line
        );

        let (extra_t1, extra_t2) = summarize_broader_and_delegated(
            &["registry", "process_visibility", "delegated_services"],
            &json!([{"service": "github", "capability": "read_work", "resources": ["octo/app"]}]),
        );
        let joined_t1 = extra_t1.join("\n");
        let joined_t2 = extra_t2.join("\n");
        assert!(joined_t1.contains("Windows registry access"), "{joined_t1}");
        assert!(
            joined_t1.contains("shared host PID namespace"),
            "{joined_t1}"
        );
        assert!(
            joined_t1.contains("broader delegated services"),
            "{joined_t1}"
        );
        assert!(joined_t1.contains("github/read_work"), "{joined_t1}");
        assert!(joined_t2.contains("octo/app"), "{joined_t2}");
    }

    #[test]
    fn landlock_and_handoff_edge_cases_are_honest() {
        // Landlock v4 + linux_ordinary_outbound disables TCP bind port filter (linux.rs:247).
        let mixed = summarize_network(
            &json!({
                "destinations": [],
                "listeners": [{"address": "127.0.0.1", "port": 8080, "transport": "tcp"}],
                "ipc": []
            }),
            &["linux_ordinary_outbound"],
            Some(&json!({"landlock_abi": 4, "linux_tcp_bind_port_enforcement": true})),
        );
        assert!(
            !mixed.tier1_line.contains("enforces declared TCP ports"),
            "must not claim Landlock port enforcement when ordinary_outbound is set: {}",
            mixed.tier1_line
        );
        assert!(
            mixed.tier1_line.contains(
                "Landlock TCP bind port filter disabled while ordinary outbound is allowed"
            ),
            "{}",
            mixed.tier1_line
        );

        // listener_handoff with UDP and port 0 must not claim "TCP" or "exact IP+port pinned".
        let udp_handoff = summarize_network(
            &json!({
                "destinations": [],
                "listeners": [],
                "listener_handoff": {
                    "candidates": [{
                        "transport": "udp",
                        "family": "ipv4",
                        "address": null,
                        "interface": "lo",
                        "port": 0,
                        "ipv6_only": false,
                        "reuse_address": true,
                        "reuse_port": false
                    }]
                },
                "ipc": []
            }),
            &[],
            None,
        );
        assert!(
            udp_handoff.tier1_line.contains("udp iface lo:ephemeral"),
            "{}",
            udp_handoff.tier1_line
        );
        assert!(
            !udp_handoff.tier1_line.contains("exact IP+port pinned"),
            "{}",
            udp_handoff.tier1_line
        );
    }

    #[test]
    fn hostile_vertical_flood_and_osc_escape_intent_are_bounded_and_isolated() {
        ensure_output_installed();
        let observed_ms = 4_102_444_800_000_i64;
        let future_exp = 4_102_448_400_i64;
        let net = json!({
            "destinations": [],
            "listeners": [{"address": "127.0.0.1", "port": 8080, "transport": "tcp"}],
            "ipc": []
        });
        let caps = json!({"landlock_abi": 4, "linux_tcp_bind_port_enforcement": true});

        let benign = g26_host_entry(
            json!({"outcome": "Harmless."}),
            json!([]),
            net.clone(),
            caps.clone(),
            future_exp,
        );
        let vertical_flood = format!("{}tail\x1b]0;unterminated-osc", "x\n".repeat(200));
        let hostile = g26_host_entry(json!(vertical_flood), json!([]), net, caps, future_exp);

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

        let rendered = crate::operator_output::render_decision_tier1(&rec_b);
        assert!(
            !rendered.contains('\x1b'),
            "ANSI/OSC escapes must be stripped"
        );
        assert!(
            rendered.contains("(truncated)"),
            "vertical flood must show truncation:\n{rendered}"
        );
        let fenced_lines = rendered
            .lines()
            .filter(|l| l.trim_start().starts_with('|'))
            .count();
        assert!(
            fenced_lines <= MAX_UNTRUSTED_INTENT_LINES + 2,
            "fenced untrusted block must stay bounded in height (got {fenced_lines} lines):\n{rendered}"
        );
    }

    #[test]
    fn unchanged_expired_host_binding_does_not_expire_unrelated_policy_change() {
        let observed_ms = 4_102_444_800_000_i64;
        let past_exp = 1_700_000_000_i64;
        let old_expired = g26_host_entry(
            json!({"outcome": "Old intent must not leak onto unrelated changes"}),
            json!([]),
            json!({"destinations": [], "listeners": [], "ipc": []}),
            json!({"landlock_abi": 4, "linux_tcp_bind_port_enforcement": true}),
            past_exp,
        );
        let assessment = json!({
            "valid": true,
            "current_state": {"observed_at_ms": observed_ms},
            "structural_changes": [
                {"path": ["hosts", "example.com", "egress"], "change": "changed", "before": "deny", "after": "allow"}
            ],
            "host_operations": {
                "before": [old_expired.clone()],
                "after": [old_expired]
            }
        });
        let rec = assess_policy_assessment_record(&assessment, "Policy change", None);
        assert_eq!(rec.status, DecisionStatus::Pending);
        assert!(
            rec.untrusted_context.is_none(),
            "unchanged host binding intent must not leak onto unrelated policy change"
        );
    }

    #[test]
    fn expired_host_grant_renders_readonly_preview_with_concrete_recovery_guidance() {
        ensure_output_installed();
        let observed_ms = 1_800_000_000_000_i64;
        let past_exp = 1_700_000_000_i64;
        let entry = g26_host_entry(
            json!({"outcome": "Serve demo."}),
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
        assert!(matches!(rec.status, DecisionStatus::Expired { .. }));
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
    fn assess_host_projects_proposed_only_ops_known_history_and_inactive_grant() {
        ensure_output_installed();
        let value = json!({
            "target_id": "windows-a",
            "issuer_id": "issuer",
            "principal": {"run": {"agent": "alice", "agent_id": "ag-1"}},
            "current_grants": [{"grant_id": "other-grant", "expires_at": 4_102_444_800_i64}],
            "proposed_grant": {"expires_at": 4_102_444_800_i64},
            "effective_authority": {
                "model": {
                    "status": "characterised",
                    "direct": [{"persistent_effects": ["service_restarted"], "unresolved_effects": []}],
                    "rules": {}
                },
                "known_persistent_effects": [{
                    "effects": ["config_written"],
                    "scopes": {"service": "Demo"},
                    "observed_at": "2027-01-01T00:00:00Z"
                }],
                "alternatives": {
                    "status-first": {"steps": [{"operation": "service-status"}], "prerequisites": []}
                },
                "native_authority": {
                    "execution_ceilings": {},
                    "model": {"direct": [], "rules": {}}
                }
            },
            "full_proposed_authority": {
                "model": {"direct": [], "rules": {}},
                "native_authority": {
                    "execution_ceilings": {
                        "write-service-config": {
                            "filesystem": {"read": [], "write": ["C:\\ProgramData\\Demo\\app.ini"]},
                            "network": {"destinations": [], "listeners": [], "ipc": []},
                            "broader": ["network_ipc", "registry"],
                            "resources": {"timeout_seconds": 30, "output_bytes": 16_777_216, "memory_bytes": 134_217_728, "processes": 4},
                            "delegated_services": []
                        }
                    },
                    "model": {
                        "direct": [{
                            "operation": "write-service-config",
                            "scopes": {"account": {"principal": {"value": "svc-demo"}}},
                            "execution_authority": "Operation execution ceiling: {}. Executable: C:\\Tools\\cfg.exe. Read paths: []."
                        }],
                        "rules": {
                            "changed_task_execution": {
                                "status": "match",
                                "consequence": "Written task files may change current or later code."
                            }
                        }
                    }
                }
            }
        });
        let rec = assess_host_decision_record(&value, "./target.json", "current");
        let tier1 = crate::operator_output::render_decision_tier1(&rec);
        let tier2 = crate::operator_output::render_decision_tier2(&rec);
        assert!(tier1.contains("C:\\ProgramData\\Demo\\app.ini"), "{tier1}");
        assert!(tier1.contains("C:\\Tools\\cfg.exe"), "{tier1}");
        assert!(tier1.contains("Windows registry access"), "{tier1}");
        assert!(tier1.contains("config_written"), "{tier1}");
        assert!(tier1.contains("Written task files may change"), "{tier1}");
        assert!(
            tier2.contains("status-first: steps: service-status"),
            "{tier2}"
        );

        // Without proposed_grant and when selected grant is missing from active current_grants,
        // must NOT inherit unrelated `other-grant` expiry (B6.4).
        let mut inactive = value.clone();
        inactive["proposed_grant"] = Value::Null;
        let rec_inactive = assess_host_decision_record(&inactive, "./target.json", "current");
        assert!(matches!(
            rec_inactive.status,
            DecisionStatus::Expired { .. }
        ));
        assert!(!rec_inactive.analysis_complete);
    }
}
