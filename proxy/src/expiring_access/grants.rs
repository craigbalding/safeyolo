use super::*;
use crate::{
    Runtime, RuntimeState,
    approvals::{Result, invalid},
    policy::{Policy, delegation::IssuedAccess, parse_expiry},
};
use time::OffsetDateTime;

const TYPES: &[(&str, &str)] = &[
    ("network_grants", "network_grant"),
    ("credential_grants", "credential_grant"),
    ("service_grants", "service_grant"),
    ("binding_grants", "contract_binding"),
    ("coord_grants", "coord_room_grant"),
];

fn scope(grant: &IssuedAccess) -> String {
    let action = &grant.action;
    let field = |key| action[key].as_str().unwrap_or("");
    match field("kind") {
        "network_allow" => format!(
            "{} {} port {}",
            field("network_action"),
            field("host"),
            action["port"]
        ),
        "credential_allow" => format!("Credential use at {}", field("host")),
        "coord_access" => format!(
            "Coord room {} {}",
            field("room_name"),
            action["permissions"]
        ),
        "service_authorize" => format!(
            "{} {} (account {}, resources {})",
            field("service"),
            field("capability"),
            field("account"),
            action["resources"]
        ),
        _ => format!(
            "{} {} (template {}, operations {})",
            field("service"),
            field("capability"),
            field("template"),
            action["grantable_operations"]
        ),
    }
}

fn view(grant: &IssuedAccess, kind: &str, policy: &Policy) -> Option<ExpiringAccess> {
    Some(ExpiringAccess {
        id: format!("policy-grant:{}", grant.approval_id),
        revision: expiry_revision(grant),
        kind: kind.into(),
        agent: grant.beneficiary.agent.clone(),
        expires_at: grant
            .expires_at
            .as_deref()
            .and_then(parse_expiry)
            .map(|end| end.unix_timestamp()),
        end_condition: if let Some(binding) = &grant.work_binding {
            Some(format!(
                "Work {} completes or is cancelled",
                binding.short_label()
            ))
        } else if grant.is_standing_timed() {
            None
        } else {
            Some("Current guest run ends or grant is revoked".into())
        },
        guest_port: None,
        audience: None,
        max_add_seconds: if grant.work_binding.is_some() {
            0
        } else {
            grant
                .expires_at
                .as_deref()
                .and_then(parse_expiry)
                .map_or(0, |end| {
                    grant.max_extension(policy, end, OffsetDateTime::now_utc())
                })
        },
        created_at: None,
        scope: Some(scope(grant)),
    })
}

fn grants(
    policy: &Policy,
) -> impl Iterator<Item = (IssuedAccess, &'static str, &'static str)> + '_ {
    TYPES.iter().flat_map(move |&(collection, kind)| {
        policy
            .issued_access_for_all_agents(collection)
            .map(move |grant| (grant, collection, kind))
    })
}

pub fn policy_grants(
    runtime: &Runtime,
    policy: &Policy,
    agent: Option<&str>,
) -> Vec<ExpiringAccess> {
    let mut rooms = std::collections::BTreeMap::new();
    grants(policy)
        .filter(|(grant, _, _)| agent.is_none_or(|name| grant.beneficiary.agent == name))
        .filter_map(|(grant, _, kind)| {
            if !grant.active(policy)
                || !crate::approvals::pending::issued_credentials_current(runtime, &grant)
            {
                return None;
            }
            if kind == "coord_room_grant" {
                let room = grant.action["room_id"].as_str()?;
                let sources = rooms.entry(room.to_owned()).or_insert_with(|| {
                    crate::coord_rooms::membership::issued_sources(policy, room).ok()
                });
                if !sources.as_ref()?.contains(&grant.approval_id) {
                    return None;
                }
            }
            view(&grant, kind, policy)
        })
        .collect()
}

pub fn extend_policy_grant(
    state: &RuntimeState,
    request: &Extend,
) -> std::result::Result<Extension, crate::Error> {
    let id = request
        .id
        .strip_prefix("policy-grant:")
        .ok_or("Select a current grant.")?;
    crate::edit_native_policy(state, true, |source| -> Result<_> {
        let runtime = state
            .read()
            .map_err(|_| invalid("Active policy is unavailable."))?;
        let policy = runtime
            .policy
            .as_ref()
            .ok_or_else(|| invalid("Active policy is unavailable."))?;
        let path = runtime
            .config
            .policy_file
            .as_ref()
            .ok_or_else(|| invalid("Policy path is unavailable."))?;
        let saved = policy
            .reload_native_source(source, path)
            .map_err(|_| invalid("Saved policy is unavailable."))?;
        let (mut grant, collection, kind) = grants(&saved)
            .find(|(grant, _, _)| grant.approval_id == id)
            .ok_or_else(|| invalid("The grant ended or was replaced. Refresh expiring access."))?;
        let previous = view(&grant, kind, policy)
            .ok_or_else(|| invalid("The grant has no renewable expiry."))?;
        if previous.revision != request.revision
            || !grant.active(policy)
            || !crate::approvals::pending::issued_credentials_current(&runtime, &grant)
            || (kind == "coord_room_grant"
                && !crate::coord_rooms::membership::issued_effective(policy, &grant)
                    .unwrap_or(false))
        {
            return Err(invalid(
                "The grant changed or is no longer active. Refresh expiring access.",
            ));
        }
        let end = grant
            .expires_at
            .as_deref()
            .and_then(parse_expiry)
            .filter(|end| *end > OffsetDateTime::now_utc())
            .ok_or_else(|| invalid("The grant has expired. Refresh expiring access."))?;
        if request.add_seconds == 0
            || request.add_seconds > grant.max_extension(&saved, end, OffsetDateTime::now_utc())
        {
            return Err(invalid(
                "The extension exceeds the current delegation bounds. Refresh expiring access.",
            ));
        }
        let end = deadline_after(end, request.add_seconds)?;
        grant
            .extend_expiry(end)
            .map_err(|error| invalid(error.to_string()))?;
        let current = view(&grant, kind, policy)
            .ok_or_else(|| invalid("The extended expiry is unavailable."))?;
        let encoded =
            serde_json::to_string(&grant).map_err(|_| invalid("Cannot encode this grant."))?;
        let (mut document, integers) = crate::policy::parse_toml_for_edit(source)
            .map_err(|_| invalid("Saved policy is unavailable."))?;
        document["agents"][&grant.beneficiary.agent][collection][id] = toml_edit::value(encoded);
        Ok((
            Extension { previous, current },
            crate::policy::restore_large_toml_integers(&document.to_string(), &integers),
        ))
    })
}
