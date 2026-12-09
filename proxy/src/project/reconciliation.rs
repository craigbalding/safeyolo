//! Read-only deployment observations and explicit reviewed retirement/rollback.
//! Runtime, policy, services and Coord remain the authoritative owners.
use super::*;
use crate::{host_agents, host_lifecycle, host_platform, operator_output};
use hyper::Method;
use std::io::IsTerminal;

async fn admin(config: &Path, path: &str, method: Method, body: Value) -> Result<Value, Error> {
    crate::native_client::admin(
        config,
        path,
        method,
        body,
        std::time::Duration::from_secs(30),
    )
    .await
}

async fn selected(config: &Path, name: &str) -> Result<Value, Error> {
    admin(
        config,
        &format!("/admin/project/{}", crate::coord_tools::segment(name)),
        Method::GET,
        Value::Null,
    )
    .await
}

pub(super) async fn selected_revision(
    config: &Path,
    name: &str,
    manifest: &Path,
    explicit: bool,
) -> Result<Option<String>, Error> {
    // Local policy selects whether a deployment exists. A failed owner read is
    // not treated as an absent binding and cannot create an update by accident.
    let policy = crate::native_config::read(config)?;
    let path = policy
        .policy_file
        .ok_or("selected instance policy unavailable")?;
    let current = crate::policy::parse_toml_document(&std::fs::read_to_string(path)?)?;
    if current
        .get("project_bindings")
        .and_then(|b| b.get(name))
        .is_none()
    {
        return Ok(None);
    }
    let view = selected(config, name).await?;
    let previous: Adoption = serde_json::from_value(view["assessment"]["project"].clone())?;
    if !explicit && previous.source_manifest.as_deref() != Some(manifest) {
        return Err("this local deployment is bound to another source; select --name NAME deliberately or choose another deployment name".into());
    }
    Ok(Some(previous.revision()))
}

async fn status(config: &Path, name: &str, options: &[String]) -> Result<Value, Error> {
    let view = selected(config, name).await?;
    let project: Adoption = serde_json::from_value(view["assessment"]["project"].clone())?;
    let mut manifest = project.source_manifest.clone();
    let mut bindings = project.bindings.clone();
    let mut rest = options;
    while let [flag, value, tail @ ..] = rest {
        match flag.as_str() {
            "--manifest" => manifest = Some(std::path::absolute(value)?),
            "--bindings" => bindings = super::load_bindings(Some(Path::new(value)))?,
            _ => return Err("use project status NAME [--manifest FILE] [--bindings FILE]".into()),
        }
        rest = tail;
    }
    if !rest.is_empty() {
        return Err("project status option needs a file".into());
    }
    let declared = if let Some(path) = manifest {
        let candidate = safeyolo_project::check(&path, bindings, &Native);
        let resolved = candidate.status() == "resolved";
        json!({"state":if resolved{"observed"}else{"unavailable"},"manifest":path,
            "definition_id":candidate.definition_id,"candidate_id":candidate.candidate_id,
            "definition_drift":if resolved{json!(candidate.definition_id!=project.candidate.definition_id)}else{Value::Null},
            "binding_drift":if resolved{json!(candidate.candidate_id!=project.candidate.candidate_id)}else{Value::Null},
            "findings":candidate.diagnostics,
            "changes":safeyolo_project::choices::source_changes(&candidate,Some(&project.candidate))})
    } else {
        json!({"state":"unavailable","reason":"no source manifest selected","definition_drift":null})
    };
    let inventory = host_agents::list()?;
    let mut agents = Vec::new();
    let requested =
        safeyolo_project::lifecycle::agent_settings(&project.candidate, &project.deployment)?;
    let source = std::fs::read_to_string(host_agents::policy_path()?)?;
    let current = crate::policy::parse_toml_document(&source)?;
    for (logical, actual) in &project.deployment.agents {
        let Some(agent) = inventory.iter().find(|agent| agent.name == *actual) else {
            agents.push(json!({"logical":logical,"name":actual,"binding_state":"missing","runtime":{"state":"unavailable"}}));
            continue;
        };
        let identity = view["agent_bindings"][logical]["agent_id"]
            .as_str()
            .ok_or("adopted identity unavailable")?;
        let drift = safeyolo_project::lifecycle::check_agent(
            logical,
            actual,
            identity,
            &current["agents"][actual],
            &requested[actual],
            host_agents::CONFIGURATION_FIELDS,
        )
        .err();
        let runtime = host_lifecycle::runtime(agent).await.unwrap_or_else(
            |error| json!({"runtime_state":"unavailable","error":error.to_string()}),
        );
        let pending_restart = if runtime["runtime_state"] == "running"
            && runtime["launch_configuration"].is_object()
        {
            json!(safeyolo_project::lifecycle::pending_restart(
                &runtime,
                &json!(agent)
            ))
        } else {
            Value::Null
        };
        agents.push(json!({"logical":logical,"name":actual,"agent_id":agent.id,"binding_state":if drift.is_some(){"drift"}else{"current"},
            "binding_finding":drift,"configured":agent,"runtime":runtime,
            "pending_restart":pending_restart}));
    }
    let catalogue = admin(config, "/admin/services", Method::GET, Value::Null).await;
    let services = match catalogue {
        Ok(catalogue) => {
            let mut required = std::collections::BTreeMap::new();
            for file in project
                .candidate
                .files
                .values()
                .filter(|file| file.kind == Kind::Service)
            {
                let definition = crate::services::ServiceDefinition::from_yaml(text(&file.bytes)?)?;
                required.insert(
                    definition.name,
                    crate::approvals::pending::digest(&definition.raw),
                );
            }
            let mut selected_names: std::collections::BTreeSet<_> = required
                .keys()
                .chain(project.deployment.services.values())
                .cloned()
                .collect();
            for settings in requested.values() {
                selected_names.extend(
                    settings
                        .get("services")
                        .and_then(Value::as_object)
                        .into_iter()
                        .flatten()
                        .map(|(name, _)| name.clone()),
                );
            }
            json!({"state":"observed","services":selected_names.iter().map(|name|{
                let actual=catalogue["services"].as_array().into_iter().flatten().find(|entry|entry["definition"]["name"]==*name);
                let revision=actual.map(|entry|crate::approvals::pending::digest(&entry["definition"]));
                json!({"name":name,"state":if actual.is_some(){"observed"}else{"missing"},"source":actual.map(|entry|&entry["source"]),
                    "revision":revision,"adopted_revision":required.get(name),
                    "definition_drift":required.get(name).map(|expected|Some(expected)!=revision.as_ref())})
            }).collect::<Vec<_>>()})
        }
        Err(error) => json!({"state":"unavailable","error":error.to_string()}),
    };
    let grants = match admin(config, "/admin/gateway/grants", Method::GET, Value::Null).await {
        Ok(view) => {
            json!({"state":"observed","grants":view["grants"].as_array().into_iter().flatten()
            .filter(|grant| project.deployment.agents.values().any(|name| grant["agent"] == *name))
            .collect::<Vec<_>>()})
        }
        Err(error) => json!({"state":"unavailable","error":error.to_string()}),
    };
    let live_policy = match admin(config, "/admin/policy/baseline", Method::GET, Value::Null).await
    {
        Ok(policy) => {
            json!({"state":"observed","list_files":policy["list_files"],"effective_lists":policy["effective"]["lists"]})
        }
        Err(error) => json!({"state":"unavailable","error":error.to_string()}),
    };
    let mut briefs = Vec::new();
    for room in project.deployment.rooms.values() {
        let origin = match crate::coord_rooms::project_room_origin(
            &host_platform::config_dir(),
            view["provenance"]["deployment_id"].as_str(),
            room,
        ) {
            Ok(origin) => origin,
            Err(error) => json!({"state":"unavailable","error":error.to_string()}),
        };
        briefs.push(
            match crate::coord_rooms::brief::read(&host_platform::config_dir(), room) {
                Ok(mut brief) => {
                    brief.as_object_mut().map(|value| value.remove("markdown"));
                    json!({"room":room,"state":"observed","brief":brief,"provenance":origin})
                }
                Err(error) => json!({"room":room,"state":"unavailable","error":error.to_string(),"provenance":origin}),
            },
        );
    }
    let mut factories = Vec::new();
    for reference in project
        .candidate
        .definitions
        .values()
        .filter(|reference| project.candidate.files[*reference].kind == Kind::Factory)
    {
        match crate::factory::project_snapshot(
            &host_platform::config_dir(),
            &project.candidate,
            reference,
            &project.deployment,
        ) {
            Ok(snapshot) => {
                let approved =
                    crate::factory::approved(&host_platform::config_dir(), &snapshot.name)
                        .map(|(current, _)| current.id())
                        .and_then(|id| id);
                let runtime = crate::factory::doctor(&host_platform::config_dir(), &snapshot).await;
                factories.push(json!({"name":snapshot.name,"adopted_snapshot":snapshot.id()?,
                    "approved":match approved {Ok(id)=>json!({"state":"observed","snapshot":id}),Err(error)=>json!({"state":"unavailable","error":error.to_string()})},
                    "runtime":match runtime {Ok(value)=>value,Err(error)=>json!({"status":"unavailable","error":error.to_string()})}}));
            }
            Err(error) => factories.push(
                json!({"definition":reference,"state":"unavailable","error":error.to_string()}),
            ),
        }
    }
    Ok(
        json!({"project":name,"status":"observed","instance_dir":host_platform::config_dir(),
        "observed_at":time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339)?,
        "declared":declared,"adopted":view["provenance"],"policy":view["observed_policy_state"],
        "binding_drift":view["binding_drift"],"shared_consumers":view["shared_consumers"],
        "agents":agents,"services":services,"grants":grants,"briefs":briefs,"factories":factories,"live_policy":live_policy,
        "live_inputs":"Current feed data, budget consumption, credentials, revocation and expiry remain with their current owners. Source definitions and local authority bindings remain reviewed inputs."}),
    )
}

async fn change(config: &Path, verb: &str, name: &str, options: &[String]) -> Result<Value, Error> {
    let (restore, options) = if verb == "rollback" {
        let Some((id, tail)) = options.split_first() else {
            return Err(
                "use project rollback NAME PRIOR_APPROVAL_ID [--operation-id req-ID]".into(),
            );
        };
        (Some(id), tail)
    } else {
        (None, options)
    };
    let operation = match options {
        [] => None,
        [flag, id] if flag == "--operation-id" => Some(id.clone()),
        _ => return Err("select --operation-id req-ID only to inspect the original review".into()),
    };
    let mut view = if let Some(operation) = operation {
        if !crate::agent_api::valid_request_id(&operation) {
            return Err("select the original req- operation ID".into());
        }
        let view = admin(
            config,
            &format!("/admin/approvals/{operation}"),
            Method::GET,
            Value::Null,
        )
        .await?;
        if view["assessment"]["project"]["deployment"]["name"] != name
            || view["assessment"]["project_action"]
                != if verb == "retire" { "retire" } else { "adopt" }
        {
            return Err("original review does not match this deployment and action; inspect approvals show before another effect".into());
        }
        view
    } else {
        let current = selected(config, name).await?;
        let mut project: Adoption =
            serde_json::from_value(current["assessment"]["project"].clone())?;
        let expected_revision = Some(project.revision());
        if let Some(id) = restore {
            if !crate::approvals::pending::valid_id(id) {
                return Err("select a canonical prior approval or request ID".into());
            }
            let prior = admin(
                config,
                &format!("/admin/approvals/{id}"),
                Method::GET,
                Value::Null,
            )
            .await?;
            let previous: Adoption =
                serde_json::from_value(prior["assessment"]["project"].clone())?;
            if previous.deployment.name != name {
                return Err("select a prior review of this same local deployment".into());
            }
            project = previous;
        }
        let operation = format!("req-{}", uuid::Uuid::new_v4().simple());
        eprintln!(
            "Project {verb} operation: {operation}; inspect this original operation in the selected instance after a lost reply."
        );
        let input = AdoptionRequest {
            operation_id: operation.clone(),
            project,
            expected_revision,
            retire: verb == "retire",
        };
        match admin(config, "/admin/project/review", Method::POST, json!(input)).await {
            Ok(view) => view,
            Err(error) => match admin(
                config,
                &format!("/admin/approvals/{operation}"),
                Method::GET,
                Value::Null,
            )
            .await
            {
                Ok(view) => view,
                Err(_) => {
                    return Ok(
                        json!({"status":"unknown","project":name,"operation_id":operation,"error":error.to_string(),
                    "next_action":format!("Inspect approvals show {operation} in this instance before another effect.")}),
                    );
                }
            },
        }
    };
    if view["status"] == "pending"
        && std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
        && !operator_output::json_requested()
    {
        println!(
            "Instance: {}\nDeployment: {}\nProposed action: {verb}",
            operator_output::path(config),
            operator_output::text(&json!(name))
        );
        crate::operator_commands::show_policy_assessment(&view["assessment"]);
        crate::operator_commands::show_evidence_fields(
            &view["assessment"]["project_source_changes"],
            2,
        );
        crate::operator_commands::show_evidence_fields(&view["assessment"]["retention"], 2);
        crate::operator_commands::show_evidence_fields(&view["assessment"]["shared_consumers"], 2);
        if let Some(answer) = crate::terminal_input::prompt(
            "Project decision [a approve, r decline, d defer, q cancel]: ",
        )? {
            match answer.trim() {
                "a" | "r" => {
                    view = crate::operator_commands::resolve_preview(
                        &host_platform::config_dir(),
                        &view,
                        if answer.trim() == "a" {
                            "approve"
                        } else {
                            "reject"
                        },
                        None,
                        Some("apply"),
                    )
                    .await?;
                }
                "d" | "q" => {}
                _ => return Err(
                    "no decision sent; inspect the original review or repeat with --operation-id"
                        .into(),
                ),
            }
        }
    }
    view["project"] = json!(name);
    view["instance_dir"] = json!(host_platform::config_dir());
    Ok(view)
}

pub(super) async fn run(config: &Path, words: &[String]) -> Result<i32, Error> {
    let [verb, name, options @ ..] = words else {
        return Err("select a local project deployment name".into());
    };
    let config = std::fs::canonicalize(config)?;
    host_platform::in_config(config.clone(), async {
        let view = if verb == "status" {
            status(&config, name, options).await?
        } else {
            change(&config, verb, name, options).await?
        };
        if operator_output::json_requested() {
            operator_output::json(&view)?;
        } else {
            println!(
                "Instance: {}\nDeployment: {}\nStatus: {}",
                operator_output::path(&config),
                operator_output::text(&json!(name)),
                operator_output::text(&view["status"])
            );
            if verb == "status" {
                println!(
                    "Declared controls: {}; definition drift: {}; local selection drift: {}",
                    operator_output::text(&view["declared"]["state"]),
                    operator_output::text(&view["declared"]["definition_drift"]),
                    operator_output::text(&view["declared"]["binding_drift"])
                );
                crate::operator_commands::show_evidence_fields(&view["declared"]["findings"], 2);
                crate::operator_commands::show_evidence_fields(&view["binding_drift"], 2);
                for agent in view["agents"].as_array().into_iter().flatten() {
                    println!(
                        "  {}: binding={}, runtime={}, restart required={}",
                        operator_output::text(&agent["name"]),
                        operator_output::text(&agent["binding_state"]),
                        operator_output::text(&agent["runtime"]["runtime_state"]),
                        operator_output::text(&agent["pending_restart"])
                    );
                }
                println!("Services, rooms and factories:");
                for field in ["services", "grants", "briefs", "factories"] {
                    crate::operator_commands::show_evidence_fields(&view[field], 2);
                }
                crate::operator_commands::show_evidence_fields(&view["shared_consumers"], 2);
            } else {
                if view["status"] == "pending" {
                    crate::operator_commands::show_policy_assessment(&view["assessment"]);
                    println!(
                        "Review {} with approvals show, then project adopt in this same instance.",
                        operator_output::text(&view["approval_id"])
                    );
                }
                if let Some(next) = view.get("next_action") {
                    println!("Next: {}", operator_output::text(next));
                }
            }
        }
        Ok(
            if matches!(
                view["status"].as_str(),
                Some("observed" | "pending" | "approved" | "rejected")
            ) {
                0
            } else {
                2
            },
        )
    })
    .await
}
