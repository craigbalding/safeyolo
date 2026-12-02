//! Parser-owned policy input. The value crate owns its opaque temporal types.
use super::{Result, invalid};
pub(crate) use safeyolo_python_json::temporal::{TemporalEntry, TemporalValue, TimestampPaths};
use serde_json::{Map, Value};
pub(super) struct ParsedPolicy {
    pub(super) document: Map<String, Value>,
    pub(super) timestamps: TimestampPaths,
}

impl ParsedPolicy {
    pub(super) fn into_parts(mut self) -> (Map<String, Value>, TimestampPaths) {
        (
            std::mem::take(&mut self.document),
            std::mem::take(&mut self.timestamps),
        )
    }
}

impl Drop for ParsedPolicy {
    fn drop(&mut self) {
        crate::credentials::wipe_json(&mut Value::Object(std::mem::take(&mut self.document)));
    }
}

#[derive(Clone, Copy)]
enum Disposition {
    Drop,
    Retain,
    Reject,
}

const METADATA: &[&str] = &[
    "version",
    "task_id",
    "description",
    "created",
    "approved",
    "brief_hash",
    "policy_hash",
];
const CONDITIONS: &[&str] = &[
    "credential",
    "method",
    "port",
    "path_prefix",
    "content_type",
    "tactics",
    "enables",
    "irreversible",
    "account",
    "agent",
    "service",
    "capability",
];
const CREDENTIAL: &[&str] = &[
    "name",
    "patterns",
    "allowed_hosts",
    "header_names",
    "suggested_url",
];
const SCAN: &[&str] = &[
    "name",
    "pattern",
    "target",
    "scope",
    "action",
    "severity",
    "message",
    "case_sensitive",
];

fn model_field(path: &[String], key: bool, fields: &[&str]) -> Disposition {
    if path.is_empty() || (!key || path.len() > 1) && fields.contains(&path[0].as_str()) {
        Disposition::Reject
    } else {
        Disposition::Drop
    }
}

fn model_array(path: &[String], key: bool, fields: &[&str]) -> Disposition {
    if path.is_empty() {
        Disposition::Reject
    } else {
        model_field(&path[1..], key, fields)
    }
}

fn addon(path: &[String], key: bool) -> Disposition {
    if path.len() <= 1 || key && path.len() == 2 {
        return Disposition::Reject;
    }
    match path[1].as_str() {
        "enabled" => Disposition::Reject,
        "settings" if path.len() == 2 || key && path.len() == 3 => Disposition::Reject,
        _ => Disposition::Retain,
    }
}

fn overrides(path: &[String], key: bool) -> Disposition {
    if path.len() <= 1 {
        return Disposition::Reject;
    }
    if key && path.len() == 2 {
        return Disposition::Drop;
    }
    match path[1].as_str() {
        "bypass" => Disposition::Reject,
        "addons" => addon(&path[2..], key),
        _ => Disposition::Drop,
    }
}

/// Classify only fields preserved by the existing canonical schema builder.
/// Host-generated permissions and overrides pass through their existing emitter.
pub(super) fn baseline_timestamps(
    timestamps: &TimestampPaths,
    host_centric: bool,
    source: &Map<String, Value>,
) -> Result<TimestampPaths> {
    let mut retained = TimestampPaths::default();
    for entry in &timestamps.entries {
        if entry.path.is_empty() {
            return Err(invalid("policy document must be a mapping"));
        }
        if entry.key && entry.path.len() == 1 {
            continue; // Unknown top-level model keys are dropped by Pydantic.
        }
        let path = &entry.path[1..];
        let disposition = match entry.path[0].as_str() {
            "metadata" => model_field(path, entry.key, METADATA),
            "required" | "budgets" | "simple_permissions" => {
                if host_centric
                    && (entry.path[0] == "simple_permissions"
                        || entry.path[0] == "budgets" && source.contains_key("global_budget"))
                {
                    Disposition::Drop
                } else {
                    Disposition::Reject
                }
            }
            "global_budget" if host_centric => Disposition::Reject,
            "credential_rules" if host_centric && source.contains_key("credentials") => {
                Disposition::Drop
            }
            "credential_rules" => model_array(path, entry.key, CREDENTIAL),
            "scan_patterns" => model_array(path, entry.key, SCAN),
            "addons" => addon(path, entry.key),
            "domains" => Disposition::Retain,
            "clients" => overrides(path, entry.key),
            // The gateway compiler alone selects its retained source fields.
            "gateway" if !host_centric => {
                if path.is_empty() {
                    Disposition::Reject
                } else {
                    Disposition::Retain
                }
            }
            _ => Disposition::Drop,
        };
        match disposition {
            Disposition::Drop => {}
            Disposition::Retain => retained.entries.push(entry.clone()),
            Disposition::Reject => {
                return Err(invalid(
                    "typed timestamp is invalid in a declared policy field",
                ));
            }
        }
    }
    Ok(retained)
}

pub(super) fn finish_domain_timestamps(timestamps: &mut TimestampPaths) -> Result<()> {
    let mut rejected = false;
    timestamps.entries.retain(|entry| {
        if entry.path.first().is_none_or(|part| part != "domains") {
            return true;
        }
        match overrides(&entry.path[1..], entry.key) {
            Disposition::Retain => true,
            Disposition::Drop => false,
            Disposition::Reject => {
                rejected = true;
                false
            }
        }
    });
    if rejected {
        return Err(invalid(
            "typed timestamp is invalid in a declared domain field",
        ));
    }
    Ok(())
}

pub(super) fn validate_permission_timestamps(
    timestamps: &TimestampPaths,
    extracted: bool,
) -> Result<()> {
    if extracted {
        return Ok(());
    }
    for entry in &timestamps.entries {
        let path = &entry.path;
        let disposition = if path.is_empty() {
            Disposition::Reject
        } else if entry.key && path.len() == 1 {
            Disposition::Drop
        } else if path[0] == "condition" {
            model_field(&path[1..], entry.key, CONDITIONS)
        } else {
            model_field(
                path,
                entry.key,
                &["action", "resource", "effect", "budget", "tier"],
            )
        };
        if matches!(disposition, Disposition::Reject) {
            return Err(invalid(
                "typed timestamp is invalid in a declared permission field",
            ));
        }
    }
    Ok(())
}

pub(super) fn validate_host_timestamps(timestamps: &TimestampPaths, wildcard: bool) -> Result<()> {
    for entry in &timestamps.entries {
        let path = &entry.path;
        if path.is_empty() {
            return Err(invalid("host configuration must be a mapping"));
        }
        if entry.key && path.len() == 1 {
            continue;
        }
        let disposition = match path[0].as_str() {
            "rate_limit" => Disposition::Reject,
            "bypass" if !wildcard => Disposition::Reject,
            "credentials" if !wildcard => Disposition::Reject,
            "addons" if !wildcard => addon(&path[1..], entry.key),
            _ => Disposition::Drop,
        };
        if matches!(disposition, Disposition::Reject) {
            return Err(invalid(
                "typed timestamp is invalid in a declared host field",
            ));
        }
    }
    Ok(())
}

pub(super) fn validate_credential_source(timestamps: &TimestampPaths) -> Result<()> {
    for entry in &timestamps.entries {
        if entry.path.len() <= 1 || entry.key && entry.path.len() == 1 {
            return Err(invalid(
                "credential declarations need string names and mappings",
            ));
        }
        if entry.key && entry.path.len() == 2 {
            continue;
        }
        if matches!(
            entry.path[1].as_str(),
            "patterns" | "headers" | "allowed_hosts" | "suggested_url"
        ) {
            return Err(invalid(
                "credential declarations must not contain typed timestamps",
            ));
        }
    }
    Ok(())
}

pub(super) fn validate_risk_timestamps(timestamps: &TimestampPaths) -> Result<()> {
    for entry in &timestamps.entries {
        if entry.path.len() <= 1 {
            return Err(invalid("risk rules must be mappings"));
        }
        if entry.key && entry.path.len() == 2 {
            continue;
        }
        if matches!(
            entry.path[1].as_str(),
            "decision" | "tactics" | "enables" | "irreversible" | "account" | "agent" | "service"
        ) {
            return Err(invalid("typed timestamp is invalid in a risk rule"));
        }
    }
    Ok(())
}
