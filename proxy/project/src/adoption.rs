//! Compose a resolved project with an operator-selected deployment. This module
//! has no file, credential, network, approval or runtime authority.
use crate::{Candidate, Kind, RequirementKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use toml_edit::{DocumentMut, Item, value};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    #[default]
    Agents,
    Instance,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Deployment {
    pub name: String,
    pub agents: BTreeMap<String, String>,
    #[serde(default)]
    pub services: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rooms: BTreeMap<String, String>,
    #[serde(default)]
    pub scope: Scope,
}

/// The deployment owner validates actual identities and dependencies. Composition
/// preserves omitted fields; it does not treat the declaration as an authority ceiling.
pub fn compose(
    candidate: &Candidate,
    base: &str,
    deployment: &Deployment,
) -> Result<String, String> {
    candidate.verify()?;
    if deployment.agents.is_empty() {
        return Err("select at least one existing agent with --agent LOGICAL=EXISTING".into());
    }
    let mut result: DocumentMut = base.parse::<DocumentMut>().map_err(|e| e.to_string())?;
    let mut requested = DocumentMut::new();
    let mut origins = BTreeMap::new();
    for reference in candidate.definitions.values() {
        let file = candidate
            .files
            .get(reference)
            .ok_or("definition input missing")?;
        if matches!(file.kind, Kind::Policy | Kind::Agents | Kind::Grants) {
            let source = std::str::from_utf8(&file.bytes).map_err(|e| e.to_string())?;
            let document: DocumentMut = source.parse::<DocumentMut>().map_err(|e| e.to_string())?;
            merge_definitions(
                requested.as_table_mut(),
                document.as_table(),
                "",
                reference,
                &mut origins,
            )?;
        }
    }
    bind_rule_agents(&mut requested, deployment)?;
    bind_services(&mut requested, deployment)?;
    for actual in deployment.agents.values() {
        if result.get("agents").and_then(|a| a.get(actual)).is_none() {
            return Err(format!(
                "selected existing agent {actual} is not configured in this deployment"
            ));
        }
    }
    let mut agent_requests = DocumentMut::new();
    let mut agent_origins = BTreeMap::new();
    if let Some(agents) = requested.get("agents") {
        for (logical, settings) in agents
            .as_table_like()
            .ok_or("agents must be a table")?
            .iter()
        {
            let actual = deployment.agents.get(logical).ok_or_else(|| {
                format!("bind logical agent {logical} with --agent {logical}=EXISTING")
            })?;
            merge_agent_setting(
                &mut agent_requests[actual],
                settings,
                &format!("agents.{actual}"),
                &format!("fixed agents.{logical}"),
                &mut agent_origins,
            )?;
        }
    }
    if let Some(hosts) = requested.get("hosts") {
        if deployment.scope == Scope::Agents {
            for actual in deployment.agents.values() {
                merge_agent_setting(
                    &mut agent_requests[actual]["hosts"],
                    hosts,
                    &format!("agents.{actual}.hosts"),
                    "fixed hosts",
                    &mut agent_origins,
                )?;
            }
        } else {
            overlay(&mut result["hosts"], hosts, "hosts")?;
        }
    }
    for (actual, settings) in agent_requests.as_table() {
        overlay(&mut result["agents"][actual], settings, "agent")?;
    }
    for (field, proposed) in requested.as_table() {
        if matches!(field, "version" | "agents" | "hosts") {
            continue;
        }
        if deployment.scope != Scope::Instance {
            return Err(format!(
                "{field} affects the instance; select --scope instance and review through the policy owner"
            ));
        }
        overlay(&mut result[field], proposed, field)?;
    }
    for (name, selection) in &candidate.selections {
        let requirement = &selection.requirement;
        let selected = selection.value.as_ref();
        let actual = requirement
            .subject
            .as_ref()
            .map(|logical| {
                deployment
                    .agents
                    .get(logical)
                    .ok_or_else(|| format!("requirements.{name}: bind logical agent {logical}"))
            })
            .transpose()?;
        match requirement.kind {
            RequirementKind::Workspace | RequirementKind::MemoryMb | RequirementKind::Mount => {
                let actual = actual
                    .ok_or_else(|| format!("requirements.{name}: an agent subject is required"))?;
                let selected = selected
                    .ok_or_else(|| format!("requirements.{name}: local selection missing"))?;
                match requirement.kind {
                    RequirementKind::MemoryMb => {
                        let memory = selected
                            .as_i64()
                            .filter(|n| *n > 0)
                            .ok_or("memory must be a positive integer")?;
                        merge_agent_setting(
                            &mut agent_requests[actual]["memory_mb"],
                            &value(memory),
                            &format!("agents.{actual}.memory_mb"),
                            &format!("requirements.{name}"),
                            &mut agent_origins,
                        )?;
                        result["agents"][actual]["memory_mb"] = value(memory);
                    }
                    RequirementKind::Workspace => {
                        let folder =
                            value(selected.as_str().ok_or("workspace must be a path string")?);
                        merge_agent_setting(
                            &mut agent_requests[actual]["folder"],
                            &folder,
                            &format!("agents.{actual}.folder"),
                            &format!("requirements.{name}"),
                            &mut agent_origins,
                        )?;
                        result["agents"][actual]["folder"] = folder;
                    }
                    RequirementKind::Mount => {
                        let host = selected.as_str().ok_or("mount must be a path string")?;
                        let destination = requirement
                            .destination
                            .as_deref()
                            .ok_or("mount destination required")?;
                        let spec = format!(
                            "{host}:{destination}{}",
                            if requirement.read_only { ":ro" } else { "" }
                        );
                        let mut requested_mounts = toml_edit::Array::new();
                        requested_mounts.push(spec.clone());
                        merge_agent_setting(
                            &mut agent_requests[actual]["mounts"],
                            &value(requested_mounts),
                            &format!("agents.{actual}.mounts"),
                            &format!("requirements.{name}"),
                            &mut agent_origins,
                        )?;
                        let item = &mut result["agents"][actual]["mounts"];
                        if item.is_none() {
                            *item = value(toml_edit::Array::new());
                        }
                        let mounts = item.as_array_mut().ok_or("mounts must be an array")?;
                        let matches: Vec<_> = mounts
                            .iter()
                            .enumerate()
                            .filter_map(|(i, v)| {
                                let v = v.as_str()?;
                                let mut parts = v.split(':');
                                (parts.nth(1) == Some(destination)).then_some(i)
                            })
                            .collect();
                        for index in matches.into_iter().rev() {
                            mounts.remove(index);
                        }
                        mounts.push(spec);
                    }
                    _ => unreachable!(),
                }
            }
            RequirementKind::Credential => {
                let actual = actual.ok_or_else(|| {
                    format!("requirements.{name}: select an agent subject for credential custody")
                })?;
                let logical_service = requirement.service.as_deref().ok_or_else(|| {
                    format!("requirements.{name}: name the native service binding with service")
                })?;
                let service = deployment
                    .services
                    .get(logical_service)
                    .map(String::as_str)
                    .unwrap_or(logical_service);
                let credential = selected
                    .and_then(serde_json::Value::as_str)
                    .ok_or("credential selection must name an existing custody reference")?;
                let requested_binding = &mut agent_requests[actual]["services"][service];
                expand_service_capability(requested_binding);
                merge_agent_setting(
                    &mut requested_binding["token"],
                    &value(credential),
                    &format!("agents.{actual}.services.{service}.token"),
                    &format!("requirements.{name}"),
                    &mut agent_origins,
                )?;
                let binding = result.get_mut("agents").and_then(|agents| existing_field_mut(agents,actual))
                    .and_then(|agent| existing_field_mut(agent,"services")).and_then(|services| existing_field_mut(services,service))
                    .ok_or_else(|| format!("requirements.{name}: request or retain an explicit capability for service {service}; a credential reference grants no service access alone"))?;
                expand_service_capability(binding);
                let table = binding
                    .as_table_like_mut()
                    .ok_or("native service binding must be a capability or table")?;
                table.insert("token", value(credential));
            }
            // These are retained selections, not minted credentials, resource
            // leases, live briefs or factory activation. Their owners consume them.
            RequirementKind::Resource
            | RequirementKind::Brief
            | RequirementKind::Parameter
            | RequirementKind::Service => (),
        }
    }
    Ok(result.to_string())
}

fn expand_service_capability(binding: &mut Item) {
    if let Some(capability) = binding.as_str() {
        let mut table = toml_edit::InlineTable::new();
        table.insert("capability", capability.into());
        *binding = value(table);
    }
}

fn setting_value(item: &Item) -> Result<toml::Value, String> {
    let mut document = DocumentMut::new();
    document.insert("setting", item.clone());
    toml::from_str(&document.to_string()).map_err(|error| error.to_string())
}

/// Accumulate project requests by actual agent and field, separately from the
/// installed base. Only the policy owner may deliberately replace base settings.
fn merge_agent_setting(
    target: &mut Item,
    proposed: &Item,
    path: &str,
    origin: &str,
    origins: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    // Native service grants accept a capability name or a capability table.
    if proposed.get("capability").is_some() && target.as_str().is_some() {
        expand_service_capability(target);
        if let Some(source) = origins.remove(path) {
            origins.insert(format!("{path}.capability"), source);
        }
    } else if target.get("capability").is_some() && proposed.as_str().is_some() {
        let mut expanded = proposed.clone();
        expand_service_capability(&mut expanded);
        return merge_agent_setting(target, &expanded, path, origin, origins);
    }
    if let Some(right) = proposed.as_table_like() {
        if target.is_none() {
            *target = Item::Table(toml_edit::Table::new());
        }
        if let Some(left) = target.as_table_like_mut() {
            for (key, item) in right.iter() {
                let mut current = left.remove(key).unwrap_or(Item::None);
                merge_agent_setting(
                    &mut current,
                    item,
                    &format!("{path}.{key}"),
                    &format!("{origin}.{key}"),
                    origins,
                )?;
                left.insert(key, current);
            }
            return Ok(());
        }
    }
    if path.ends_with(".mounts")
        && let Some(mounts) = proposed.as_array()
    {
        if target.is_none() {
            *target = value(toml_edit::Array::new());
        }
        let current = target.as_array_mut().ok_or("mounts must be an array")?;
        for mount in mounts {
            let spec = mount.as_str().ok_or("mount must be a path string")?;
            let destination = spec.split(':').nth(1).ok_or("mount destination required")?;
            let mount_path = format!("{path}[{destination}]");
            if let Some(existing) = current.iter().find(|entry| {
                entry.as_str().and_then(|spec| spec.split(':').nth(1)) == Some(destination)
            }) {
                if existing.as_str() != Some(spec) {
                    return Err(agent_conflict(&mount_path, origin, origins));
                }
            } else {
                current.push(mount.clone());
                origins.insert(mount_path, origin.into());
            }
        }
        return Ok(());
    }
    if target.is_none() {
        *target = proposed.clone();
        origins.insert(path.into(), origin.into());
    } else if setting_value(target)? != setting_value(proposed)? {
        return Err(agent_conflict(path, origin, origins));
    }
    Ok(())
}

fn agent_conflict(path: &str, origin: &str, origins: &BTreeMap<String, String>) -> String {
    format!(
        "{origin}: conflicts with {} at {path}; select compatible project requirements",
        origins
            .get(path)
            .map(String::as_str)
            .unwrap_or("another project contribution")
    )
}

// Item::get_mut inserts absent keys, including None entries in inline tables.
// Optional native fields must be read through their table's existing-key lookup.
fn existing_field_mut<'a>(item: &'a mut Item, key: &str) -> Option<&'a mut Item> {
    item.as_table_like_mut()?.get_mut(key)
}

fn bind_rule_agents(document: &mut DocumentMut, deployment: &Deployment) -> Result<(), String> {
    for field in ["permissions", "check_rules"] {
        let Some(item) = document.get_mut(field) else {
            continue;
        };
        let mut rules = rows(item)?;
        for rule in &mut rules {
            let agent = if field == "permissions" {
                rule.get_mut("conditions")
                    .and_then(|conditions| existing_field_mut(conditions, "agent"))
            } else {
                rule.get_mut("agent")
            };
            if let Some(agent) = agent
                && let Some(actual) = agent
                    .as_str()
                    .and_then(|logical| deployment.agents.get(logical))
            {
                *agent = value(actual);
            }
        }
        set_rule_tables(item, rules);
    }
    Ok(())
}

fn rename_services(services: &mut Item, deployment: &Deployment) -> Result<(), String> {
    let table = services
        .as_table_like_mut()
        .ok_or("native services must be a table")?;
    for (logical, actual) in &deployment.services {
        if logical == actual {
            continue;
        }
        if let Some(request) = table.remove(logical) {
            if table.contains_key(actual) {
                return Err(format!(
                    "local service {logical} conflicts with explicit native service {actual}"
                ));
            }
            table.insert(actual, request);
        }
    }
    Ok(())
}

/// Apply resolved local service names before native validation or composition.
/// This changes references only; it neither installs a definition nor grants access.
pub fn bind_services(document: &mut DocumentMut, deployment: &Deployment) -> Result<(), String> {
    if let Some(agents) = document.get_mut("agents").and_then(Item::as_table_like_mut) {
        for (_, agent) in agents.iter_mut() {
            if let Some(services) = existing_field_mut(agent, "services") {
                rename_services(services, deployment)?;
            }
            if agent
                .get("hosts")
                .and_then(Item::as_table_like)
                .is_some_and(|hosts| hosts.iter().any(|(_, host)| host.get("service").is_some()))
            {
                return Err("gateway host mappings belong to top-level hosts with --scope instance; agent-specific service grants remain under agents.NAME.services".into());
            }
        }
    }
    if let Some(services) = document.get_mut("services") {
        rename_services(services, deployment)?;
    }
    if let Some(hosts) = document.get_mut("hosts").and_then(Item::as_table_like_mut) {
        for (_, host) in hosts.iter_mut() {
            if let Some(service) = existing_field_mut(host, "service") {
                if deployment.scope != Scope::Instance {
                    return Err("hosts.*.service changes the instance gateway mapping; select --scope instance and review its shared consumers".into());
                }
                if let Some(actual) = service
                    .as_str()
                    .and_then(|name| deployment.services.get(name))
                {
                    *service = value(actual);
                }
            }
        }
    }
    Ok(())
}

/// Native tables compose only disjoint fields. There is no override order.
/// The listed sequence fields are additive native requests, validated by Policy.
pub fn merge_definitions(
    target: &mut toml_edit::Table,
    source: &toml_edit::Table,
    prefix: &str,
    origin: &str,
    origins: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    for (key, proposed) in source {
        let path = if prefix.is_empty() {
            key.to_owned()
        } else {
            format!("{prefix}.{key}")
        };
        if !target.contains_key(key) {
            target.insert(key, proposed.clone());
            record_origin(proposed, &path, origin, origins);
            continue;
        }
        let current = target.get_mut(key).expect("existing native contribution");
        if path == "version" && current.as_str() == proposed.as_str() {
            continue;
        }
        if let (Some(left), Some(right)) = (current.as_table_mut(), proposed.as_table()) {
            merge_definitions(left, right, &path, origin, origins)?;
        } else if matches!(
            path.as_str(),
            "permissions" | "check_rules" | "work_bindings" | "scan_patterns"
        ) && let (Some(left), Some(right)) = (
            current.as_array_of_tables_mut(),
            proposed.as_array_of_tables(),
        ) {
            for table in right.iter() {
                left.push(table.clone());
            }
        } else if matches!(
            path.as_str(),
            "permissions" | "check_rules" | "work_bindings" | "scan_patterns"
        ) && let (Some(left), Some(right)) = (current.as_array_mut(), proposed.as_array())
        {
            for value in right {
                left.push(value.clone());
            }
        } else {
            return Err(format!(
                "{origin}:{path}: duplicate or conflicting native contribution; also declared at {}:{path}; select one definition for this field",
                origins
                    .get(&path)
                    .map(String::as_str)
                    .unwrap_or("another input")
            ));
        }
    }
    Ok(())
}

fn record_origin(item: &Item, path: &str, origin: &str, origins: &mut BTreeMap<String, String>) {
    if let Some(table) = item.as_table() {
        for (key, value) in table {
            record_origin(value, &format!("{path}.{key}"), origin, origins);
        }
    } else {
        origins.insert(path.into(), origin.into());
    }
}

/// Maps preserve unspecified fields. Scalar and list settings replace only the
/// explicitly selected field. Native rule sequences preserve unrelated rules.
fn overlay(target: &mut Item, proposed: &Item, field: &str) -> Result<(), String> {
    if target.is_none() {
        *target = proposed.clone();
        return Ok(());
    }
    if matches!(
        field,
        "permissions" | "check_rules" | "work_bindings" | "scan_patterns"
    ) {
        return rules(target, proposed, field);
    }
    if let (Some(left), Some(right)) = (target.as_table_like_mut(), proposed.as_table_like()) {
        for (key, item) in right.iter() {
            if !left.contains_key(key) {
                left.insert(key, item.clone());
            } else {
                overlay(left.get_mut(key).expect("existing field"), item, key)?;
            }
        }
    } else {
        *target = proposed.clone();
    }
    Ok(())
}

fn rows(item: &Item) -> Result<Vec<toml_edit::Table>, String> {
    if let Some(tables) = item.as_array_of_tables() {
        return Ok(tables.iter().cloned().collect());
    }
    item.as_array()
        .ok_or("native rules must be a sequence")?
        .iter()
        .map(|value| {
            value
                .as_inline_table()
                .cloned()
                .map(toml_edit::InlineTable::into_table)
                .ok_or_else(|| "native rule must be a table".into())
        })
        .collect()
}

fn rule_key(table: &toml_edit::Table, field: &str) -> Result<String, String> {
    let mut selected = toml_edit::Table::new();
    let fields = if field == "permissions" {
        &["action", "resource", "conditions"][..]
    } else {
        &["name"][..]
    };
    for key in fields {
        if let Some(item) = table.get(key) {
            selected.insert(key, item.clone());
        }
    }
    let mut document = DocumentMut::new();
    document.insert("rule", Item::Table(selected));
    // The native matcher fields have ordinary TOML types. Semantic comparison
    // avoids making whitespace or quote style choose a different rule.
    let value: toml::Value =
        toml::from_str(&document.to_string()).map_err(|error| error.to_string())?;
    serde_json::to_string(&value).map_err(|error| error.to_string())
}

fn rules(target: &mut Item, proposed: &Item, field: &str) -> Result<(), String> {
    let mut current = rows(target)?;
    for rule in rows(proposed)? {
        let key = rule_key(&rule, field)?;
        let mut matches = Vec::new();
        for (index, existing) in current.iter().enumerate() {
            if rule_key(existing, field)? == key {
                matches.push(index);
            }
        }
        if let Some(first) = matches.first().copied() {
            for index in matches.into_iter().skip(1).rev() {
                current.remove(index);
            }
            current[first] = rule;
        } else {
            current.push(rule);
        }
    }
    set_rule_tables(target, current);
    Ok(())
}

fn set_rule_tables(target: &mut Item, rules: Vec<toml_edit::Table>) {
    if target.is_array_of_tables() {
        let mut tables = toml_edit::ArrayOfTables::new();
        for rule in rules {
            tables.push(rule);
        }
        *target = Item::ArrayOfTables(tables);
    } else {
        let mut values = toml_edit::Array::new();
        for rule in rules {
            values.push(rule.into_inline_table());
        }
        *target = value(values);
    }
}

#[cfg(test)]
#[path = "adoption_tests.rs"]
mod tests;
