//! Route navigable references to the selected instance's existing state owners.
use super::{host_agents, host_platform, host_runs};
use crate::{Error, approvals::pending};
use serde_json::{Value, json};
pub(super) const PAGE_SIZE: u32 = 100;

const ROOTS: &[&str] = &[
    "proxy/process",
    "agents",
    "policy/support",
    "approvals",
    "activity",
    "flows",
];

pub(super) fn request_id(id: &str) -> bool {
    crate::agent_api::valid_request_id(id) && !id.ends_with('\n')
}

pub(super) fn request_links(id: &str) -> Vec<String> {
    vec![
        format!("approvals/{id}"),
        format!("activity/{id}"),
        format!("flows/{id}"),
    ]
}

pub(super) fn hex_identity(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn saved_support() -> Result<Value, Error> {
    let policy = crate::policy::Policy::from_native_path(&host_agents::policy_path()?)?;
    let grants = policy
        .support_grants()
        .into_iter()
        .map(|(id, grant)| {
            json!({
                "grant_id": id, "support": grant.support, "targets": grant.targets,
                "guest_admin": grant.guest_admin, "lifecycle": grant.lifecycle,
                "expires_at": grant.expires_at, "acknowledged_and_unexpired": grant.active()
            })
        })
        .collect::<Vec<_>>();
    Ok(json!(grants))
}

fn recorded_approvals(
    config: &crate::Config,
    key: Option<&str>,
    after: i64,
) -> Result<(Value, Option<i64>), Error> {
    let path = config.data_dir().join("approvals.sqlite3");
    let (mut rows, next) = pending::recorded_metadata(&path, key, after, PAGE_SIZE)?;
    for row in &mut rows {
        if let Some(id) = row["approval_id"].as_str() {
            row["reference"] = json!(format!("approvals/{id}"));
        }
        // Equivalent submissions can have a different request ID from the
        // original row. Follow the request the agent actually asked about.
        let request = key
            .filter(|id| request_id(id))
            .or_else(|| row["request_id"].as_str());
        let mut links = request
            .filter(|id| request_id(id))
            .map(request_links)
            .unwrap_or_default();
        if let Some(id) = row["agent_id"].as_str() {
            links.push(format!("agents/{id}"));
        }
        row["references"] = json!(links);
    }
    Ok((json!(rows), next))
}

fn recorded_flows(
    config: &crate::Config,
    key: Option<&str>,
    after: i64,
) -> Result<(Value, Option<i64>), Error> {
    let (mut rows, next) =
        crate::flow_store::recorded_metadata(&config.flow_store_db_path, key, after, PAGE_SIZE)?;
    for row in &mut rows {
        if let Some(id) = row["request_id"].as_str() {
            row["references"] = json!(request_links(id));
        }
    }
    Ok((json!(rows), next))
}

async fn read(reference: &str) -> Result<Value, Error> {
    let (path, cursor) = reference
        .split_once("?after=")
        .map_or((reference, None), |(path, cursor)| (path, Some(cursor)));
    let (source, key) = path.split_once('/').unwrap_or((path, ""));
    let selected = (!key.is_empty()).then_some(key);
    let config = || crate::native_config::read(&host_platform::config_path());
    if cursor.is_some()
        && !(source == "activity" || (matches!(source, "approvals" | "flows") && key.is_empty()))
    {
        return Ok(unknown());
    }
    let after = || -> Result<i64, Error> { Ok(cursor.unwrap_or("0").parse::<u64>()?.try_into()?) };
    let mut next = None;
    let (evidence, data) = match (source, key) {
        ("agents", "") => {
            let rows = host_agents::saved_inventory()?.into_iter().map(|agent| {
                json!({"name":agent.name, "agent_id":agent.id, "reference":format!("agents/{}", agent.id)})
            }).collect::<Vec<_>>();
            ("saved", json!(rows))
        }
        ("agents", rest) => {
            let (id, section) = rest.split_once('/').unwrap_or((rest, ""));
            if !safeyolo_audit_log::valid_agent_id(id) {
                return Ok(unknown());
            }
            let agents = host_agents::saved_inventory()?;
            let Some(agent) = host_agents::by_id(&agents, id)? else {
                return Ok(json!({"reference":reference, "status":"absent"}));
            };
            match section {
                "" => {
                    let before = host_runs::read(&agent.name)?;
                    let observed = host_runs::observe(&agent.name).await;
                    let launch = crate::host_lifecycle::recorded_launch(agent)
                        .unwrap_or_else(|_| json!({"status":"unavailable"}));
                    let after = host_runs::read(&agent.name)?;
                    let observed_id = observed["run_id"].as_str();
                    if host_agents::refresh(agent).is_err()
                        || before != after
                        || after.as_ref().is_some_and(|run| {
                            run["name"] != agent.name
                                || run["agent_id"] != agent.id
                                || observed_id.is_some_and(|id| run["run_id"] != id)
                        })
                        || (after.is_none() && observed_id.is_some())
                    {
                        return Ok(json!({"reference":reference,"status":"stale"}));
                    }
                    let mut runtime = crate::peer_support::operations::runtime_facts(&observed);
                    if !observed_id.is_some_and(hex_identity) {
                        runtime["run_id"] = Value::Null;
                    }
                    let mut links = vec![
                        format!("agents/{id}/coord"),
                        format!("activity/{id}"),
                        "policy/support".into(),
                    ];
                    if let Some(id) = launch["launch_id"].as_str() {
                        links.push(format!("activity/{id}"));
                    }
                    let data = json!({
                        "name":agent.name, "agent_id":id,
                        "runtime":runtime,
                        "recorded_launch":launch, "references":links
                    });
                    ("host-observed", data)
                }
                "coord" => (
                    "retained",
                    crate::coord_rooms::agent_references(&host_platform::config_dir(), id)?,
                ),
                _ => return Ok(unknown()),
            }
        }
        ("policy", "support") => ("saved", saved_support()?),
        ("approvals", _) if selected.is_none_or(pending::valid_id) => {
            let (rows, more) = recorded_approvals(&config()?, selected, after()?)?;
            next = more.map(|id| id.to_string());
            ("recorded", rows)
        }
        ("activity", _)
            if selected.is_none_or(|id| {
                request_id(id)
                    || safeyolo_host_executor::valid_agent_id(id)
                    || crate::host_lifecycle::valid_launch_id(id)
            }) =>
        {
            let (rows, more) = super::activity::page(&config()?, selected, cursor)?;
            next = more;
            ("retained", rows)
        }
        ("flows", _) if selected.is_none_or(request_id) => {
            let (rows, more) = recorded_flows(&config()?, selected, after()?)?;
            next = more.map(|id| id.to_string());
            ("retained", rows)
        }
        _ => return Ok(unknown()),
    };
    Ok(json!({
        "reference":reference, "evidence":evidence,
        "observed_at":time::OffsetDateTime::now_utc().to_string(), "data":data,
        "next_reference": next.map(|cursor| format!("{path}?after={cursor}"))
    }))
}

fn unknown() -> Value {
    json!({"error":"Unknown reference. Use list and follow the returned references."})
}

pub(super) async fn answer(query: &str) -> Value {
    if query == "list" {
        return json!({"references":ROOTS});
    }
    let Some(reference) = query.strip_prefix("read ") else {
        return unknown();
    };
    if reference == "proxy/process" {
        return json!({"reference":reference,"observed_at":time::OffsetDateTime::now_utc().to_string(),"verified":super::super::proxy_live()});
    }
    read(reference).await.unwrap_or_else(|_|json!({"reference":reference,"status":"unavailable","error":"The selected source could not be read."}))
}

#[cfg(test)]
#[path = "state_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "inventory_tests.rs"]
mod inventory_tests;
