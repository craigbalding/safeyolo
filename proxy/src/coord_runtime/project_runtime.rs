//! Project workflow, reconciliation, lifecycle, and CLI layered above
//! `safeyolo_proxy::project`.

pub use safeyolo_proxy::project::*;

use crate::Error;
use safeyolo_project::{Candidate, Kind, Manifest, RequirementKind};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

#[path = "../project/workflow.rs"]
mod workflow;
pub use workflow::launch;

#[path = "../project/lifecycle.rs"]
mod lifecycle;
#[path = "../project/reconciliation.rs"]
mod reconciliation;

pub async fn run(config: &Path, args: &[String]) -> Result<i32, Error> {
    let words = crate::operator_output::without_json(args);
    if words
        .first()
        .is_some_and(|word| matches!(word.as_str(), "status" | "retire" | "rollback"))
    {
        return reconciliation::run(config, &words).await;
    }
    if words
        .first()
        .is_some_and(|word| matches!(word.as_str(), "prepare" | "run" | "brief"))
    {
        return lifecycle::run(config, &words).await;
    }
    if words
        .first()
        .is_none_or(|word| !matches!(word.as_str(), "review" | "adopt" | "show"))
    {
        return check_run(args);
    }
    if words
        .first()
        .is_some_and(|word| matches!(word.as_str(), "adopt" | "show"))
        && words.len() != 2
    {
        return Err(crate::cli_spec::usage::PROJECT.into());
    }
    let view = if let [verb, name] = words.as_slice()
        && verb == "show"
    {
        crate::native_client::admin(
            config,
            &format!(
                "/admin/project/{}",
                percent_encoding::utf8_percent_encode(name, percent_encoding::NON_ALPHANUMERIC)
            ),
            hyper::Method::GET,
            Value::Null,
            std::time::Duration::from_secs(5),
        )
        .await?
    } else if let [verb, id] = words.as_slice()
        && verb == "adopt"
    {
        if !crate::approvals::pending::valid_id(id) {
            return Err("select a project review approval ID".into());
        }
        let current = crate::native_client::admin(
            config,
            &format!("/admin/approvals/{id}"),
            hyper::Method::GET,
            Value::Null,
            std::time::Duration::from_secs(5),
        )
        .await?;
        if current["assessment"]["project"].is_null() {
            return Err("selected approval is not a retained project review".into());
        }
        crate::native_client::admin(
            config,
            &format!("/admin/approvals/{id}"),
            hyper::Method::POST,
            json!({"decision":"approve","option":"apply"}),
            std::time::Duration::from_secs(30),
        )
        .await?
    } else {
        let mut manifest = None;
        let mut bindings = None;
        let mut deployment = safeyolo_project::adoption::Deployment::default();
        let mut operation = None;
        let mut explicit_name = false;
        let mut rest = &words[1..];
        while let Some(word) = rest.first() {
            match word.as_str() {
                "--bindings" | "--agent" | "--room" | "--scope" | "--operation-id" | "--name"
                    if rest.len() >= 2 =>
                {
                    let selected = &rest[1];
                    match word.as_str() {
                        "--bindings" => {
                            if bindings.replace(PathBuf::from(selected)).is_some() {
                                return Err("duplicate --bindings".into());
                            }
                        }
                        "--name" => {
                            deployment.name = selected.clone();
                            explicit_name = true;
                        }
                        "--agent" => {
                            let (logical, actual) = selected
                                .split_once('=')
                                .ok_or("use --agent LOGICAL=EXISTING")?;
                            if deployment
                                .agents
                                .insert(logical.into(), actual.into())
                                .is_some()
                            {
                                return Err("duplicate logical agent binding".into());
                            }
                        }
                        "--room" => {
                            let (logical, actual) =
                                selected.split_once('=').ok_or("use --room LOGICAL=LOCAL")?;
                            if !crate::coord_supervisor::simple_name(logical)
                                || !crate::coord_supervisor::simple_name(actual)
                                || deployment
                                    .rooms
                                    .insert(logical.into(), actual.into())
                                    .is_some()
                            {
                                return Err(
                                    "select distinct logical room names with --room LOGICAL=LOCAL"
                                        .into(),
                                );
                            }
                        }
                        "--scope" => {
                            deployment.scope = match selected.as_str() {
                                "agents" => safeyolo_project::adoption::Scope::Agents,
                                "instance" => safeyolo_project::adoption::Scope::Instance,
                                _ => return Err("scope must be agents or instance".into()),
                            }
                        }
                        "--operation-id" => {
                            if operation.replace(selected.clone()).is_some() {
                                return Err("duplicate --operation-id".into());
                            }
                        }
                        _ => unreachable!(),
                    }
                    rest = &rest[2..];
                }
                word if !word.starts_with('-') && manifest.is_none() => {
                    manifest = Some(PathBuf::from(word));
                    rest = &rest[1..];
                }
                _ => return Err(format!("unexpected project review argument: {word}").into()),
            }
        }
        let path = std::path::absolute(
            manifest.unwrap_or_else(|| PathBuf::from(".safeyolo/project.toml")),
        )?;
        if deployment.name.is_empty() {
            deployment.name = safeyolo_project::source_root(&path)
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("project")
                .to_owned();
        }
        let bindings = load_bindings(bindings.as_deref())?;
        let candidate = safeyolo_project::check(&path, bindings.clone(), &Native);
        candidate.verify()?;
        deployment.services = selected_services(&candidate)?;
        let expected_revision =
            reconciliation::selected_revision(config, &deployment.name, &path, explicit_name)
                .await?;
        let operation =
            operation.unwrap_or_else(|| format!("req-{}", uuid::Uuid::new_v4().simple()));
        if !crate::agent_api::valid_request_id(&operation) {
            return Err(
                "project review operation ID must be req- followed by 32 hexadecimal characters"
                    .into(),
            );
        }
        eprintln!(
            "Project review operation: {operation}. After a lost reply, inspect this original ID with approvals show."
        );
        crate::native_client::admin(
            config,
            "/admin/project/review",
            hyper::Method::POST,
            json!(AdoptionRequest {
                operation_id: operation,
                project: Adoption {
                    candidate,
                    deployment,
                    bindings,
                    source_manifest: Some(path)
                },
                expected_revision,
                retire: false
            }),
            std::time::Duration::from_secs(30),
        )
        .await?
    };
    if crate::operator_output::json_requested() {
        crate::operator_output::json(&view)?;
    } else {
        println!("Configuration: {}", crate::operator_output::path(config));
        println!(
            "Project: {}",
            crate::operator_output::text(
                &view["project_status"]
                    .as_str()
                    .map_or_else(|| view["status"].clone(), |s| json!(s))
            )
        );
        if let Some(id) = view.get("approval_id") {
            println!("Review: {}", crate::operator_output::text(id));
        }
        if let Some(project) = view["assessment"].get("project") {
            println!(
                "Selected deployment: {}",
                crate::operator_output::text(&project["deployment"])
            );
            println!(
                "Resolved control candidate: {}",
                crate::operator_output::text(&project["candidate"]["candidate_id"])
            );
        }
        if let Some(authority) = view.get("current_authority") {
            println!("{}", crate::operator_output::text(authority));
        }
        crate::operator_views::show_policy_assessment(&view["assessment"]);
        if view["status"] == "pending" {
            println!(
                "Adopt with: {} project adopt {}. Reject or defer through approvals.",
                crate::operator_output::instance_command(config)?,
                crate::operator_output::text(&view["approval_id"])
            );
        } else if let Some(next) = view.get("next_action") {
            println!("Next: {}", crate::operator_output::text(next));
        } else {
            println!("Result: {}", crate::operator_output::text(&view["result"]));
        }
    }
    Ok(
        if matches!(view["status"].as_str(), Some("pending" | "approved")) {
            0
        } else {
            2
        },
    )
}

fn check_run(args: &[String]) -> Result<i32, Error> {
    let args = crate::operator_output::without_json(args);
    if args == ["schema"] {
        crate::operator_output::json(&serde_json::to_value(schemars::schema_for!(Manifest))?)?;
        return Ok(0);
    }
    if args.first().is_none_or(|a| a != "check") {
        return Err(crate::cli_spec::usage::PROJECT_CHECK.into());
    }
    let mut manifest = None;
    let mut bindings_file = None;
    let mut against = None;
    let mut rest = &args[1..];
    while let Some(argument) = rest.first() {
        match argument.as_str() {
            "--bindings" | "--against" if rest.len() >= 2 => {
                let selected = if argument == "--bindings" {
                    &mut bindings_file
                } else {
                    &mut against
                };
                if selected.replace(PathBuf::from(&rest[1])).is_some() {
                    return Err(format!("duplicate option {argument}").into());
                }
                rest = &rest[2..];
            }
            argument if !argument.starts_with('-') && manifest.is_none() => {
                manifest = Some(PathBuf::from(argument));
                rest = &rest[1..];
            }
            _ => return Err(format!("unexpected project check argument: {argument}").into()),
        }
    }
    let manifest =
        std::path::absolute(manifest.unwrap_or_else(|| PathBuf::from(".safeyolo/project.toml")))?;
    let bindings = load_bindings(bindings_file.as_deref())?;
    let candidate = safeyolo_project::check(&manifest, bindings, &Native);
    let changes = against
        .map(|file| -> Result<Value, Error> {
            let value: Value = serde_json::from_slice(&std::fs::read(file)?)?;
            let previous: Candidate =
                serde_json::from_value(value.get("candidate").cloned().unwrap_or(value))?;
            Ok(candidate.changes(&previous))
        })
        .transpose()?;
    if crate::operator_output::json_requested() {
        crate::operator_output::json(
            &json!({"status":candidate.status(),"candidate":candidate,"changes":changes}),
        )?;
    } else {
        println!(
            "Project check: {}\nSource: {}\nDefinition: {}\nCandidate: {}",
            candidate.status(),
            crate::operator_output::path(&manifest),
            candidate.definition_id,
            candidate.candidate_id
        );
        println!(
            "{} definitions, {} retained control inputs, {} local requirements",
            candidate.definitions.len(),
            candidate.files.len(),
            candidate.selections.len()
        );
        for (name, selection) in &candidate.selections {
            let private = matches!(
                selection.requirement.kind,
                RequirementKind::Credential
                    | RequirementKind::Workspace
                    | RequirementKind::Mount
                    | RequirementKind::Brief
                    | RequirementKind::Resource
            );
            let value = if private && selection.value.is_some() {
                "selected private binding".to_owned()
            } else {
                selection
                    .value
                    .as_ref()
                    .map(Value::to_string)
                    .unwrap_or_else(|| {
                        selection
                            .service_reference
                            .clone()
                            .unwrap_or_else(|| "unresolved".into())
                    })
            };
            println!(
                "  {}: {} ({})",
                crate::operator_output::text(&json!(name)),
                crate::operator_output::text(&json!(value)),
                selection.origin
            );
        }
        for diagnostic in &candidate.diagnostics {
            println!(
                "{}: {}: {}",
                diagnostic.state,
                crate::operator_output::text(&json!(diagnostic.source)),
                crate::operator_output::text(&json!(diagnostic.message))
            );
        }
        for check in &candidate.target_checks {
            println!(
                "Target check: {}",
                crate::operator_output::text(&json!(check))
            );
        }
        if let Some(changes) = changes {
            println!("Declared changes: {changes}");
        }
    }
    Ok(candidate.exit_code())
}
