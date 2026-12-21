//! Project launch composes the resolver and the existing approval/agent owners.
//! Private choices and operation identity live in the canonical project review.
use super::{Adoption, Bindings, Candidate, Kind, Native, RequirementKind};
use crate::{Error, host_agents, host_platform, operator_output};
use hyper::Method;
use safeyolo_project::{Choice, LocalFile, adoption::Deployment, choices};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::IsTerminal,
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Default)]
struct Options {
    manifest: Option<PathBuf>,
    bindings: Option<PathBuf>,
    project_name: Option<String>,
    agents: BTreeMap<String, String>,
    rooms: BTreeMap<String, String>,
    values: BTreeMap<String, String>,
    scope: Option<safeyolo_project::adoption::Scope>,
    decision: Option<String>,
    operation: Option<String>,
    review_only: bool,
    fresh: bool,
    no_project: bool,
    workspace: Option<PathBuf>,
    workspace_argument: Option<usize>,
    name: Option<String>,
    ordinary: Vec<String>,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self, Error> {
        let mut options = Self::default();
        let mut rest = args;
        while let Some(word) = rest.first() {
            match word.as_str() {
                "--project" | "--bindings" | "--project-name" | "--agent" | "--room" | "--set"
                | "--scope" | "--decision" | "--operation-id" => {
                    let value = rest.get(1).ok_or_else(|| format!("{word} needs a value"))?;
                    match word.as_str() {
                        "--project" => {
                            if options.manifest.replace(value.into()).is_some() {
                                return Err("duplicate --project".into());
                            }
                        }
                        "--bindings" => {
                            if options.bindings.replace(value.into()).is_some() {
                                return Err("duplicate --bindings".into());
                            }
                        }
                        "--project-name" => {
                            if options.project_name.replace(value.clone()).is_some() {
                                return Err("duplicate --project-name".into());
                            }
                        }
                        "--agent" | "--room" | "--set" => {
                            let (name, value) = value.split_once('=').ok_or("use NAME=VALUE")?;
                            let selected = if word == "--agent" {
                                &mut options.agents
                            } else if word == "--room" {
                                &mut options.rooms
                            } else {
                                &mut options.values
                            };
                            if name.is_empty()
                                || selected.insert(name.into(), value.into()).is_some()
                            {
                                return Err(format!("empty or duplicate {word} selection").into());
                            }
                        }
                        "--scope" => {
                            let scope = match value.as_str() {
                                "agents" => safeyolo_project::adoption::Scope::Agents,
                                "instance" => safeyolo_project::adoption::Scope::Instance,
                                _ => return Err("scope must be agents or instance".into()),
                            };
                            if options.scope.replace(scope).is_some() {
                                return Err("duplicate --scope".into());
                            }
                        }
                        "--decision" => {
                            if !matches!(value.as_str(), "approve" | "reject" | "defer") {
                                return Err("decision must be approve, reject or defer".into());
                            }
                            if options.decision.replace(value.clone()).is_some() {
                                return Err("duplicate --decision".into());
                            }
                        }
                        "--operation-id" => {
                            if options.operation.replace(value.clone()).is_some() {
                                return Err("duplicate --operation-id".into());
                            }
                        }
                        _ => unreachable!(),
                    }
                    rest = &rest[2..];
                }
                "--review-only" => {
                    options.review_only = true;
                    rest = &rest[1..];
                }
                "--confirm-fresh-identity" => {
                    options.fresh = true;
                    rest = &rest[1..];
                }
                "--no-project" => {
                    options.no_project = true;
                    rest = &rest[1..];
                }
                "--name" | "--harness" | "--launcher" | "--auth" | "--authentication" => {
                    let value = rest.get(1).ok_or_else(|| format!("{word} needs a value"))?;
                    if word == "--name" && options.name.replace(value.clone()).is_some() {
                        return Err("duplicate --name".into());
                    }
                    options.ordinary.extend_from_slice(&rest[..2]);
                    rest = &rest[2..];
                }
                "--dangerously-allow-unowned" | "--keep-running" => {
                    options.ordinary.push(word.clone());
                    rest = &rest[1..];
                }
                word if !word.starts_with('-') => {
                    if options.workspace.replace(word.into()).is_some() {
                        return Err("launch accepts one workspace".into());
                    }
                    options.workspace_argument = Some(options.ordinary.len());
                    options.ordinary.push(word.into());
                    rest = &rest[1..];
                }
                _ => {
                    return Err(
                        format!("unknown launch option: {word}; use agent launch --help").into(),
                    );
                }
            }
        }
        if options.review_only && options.decision.is_some() {
            return Err("select --review-only or --decision, not both".into());
        }
        Ok(options)
    }

    fn project_options(&self) -> bool {
        self.manifest.is_some()
            || self.bindings.is_some()
            || self.project_name.is_some()
            || !self.agents.is_empty()
            || !self.rooms.is_empty()
            || !self.values.is_empty()
            || self.scope.is_some()
            || self.decision.is_some()
            || self.operation.is_some()
            || self.review_only
            || self.fresh
    }
}

fn text(value: impl serde::Serialize) -> String {
    operator_output::text(&json!(value))
}

fn selected_path(name: &str) -> String {
    format!(
        "/admin/project/{}",
        percent_encoding::utf8_percent_encode(name, percent_encoding::NON_ALPHANUMERIC)
    )
}

async fn admin(path: &str, method: Method, body: Value) -> Result<Value, Error> {
    crate::native_client::admin(
        &host_platform::config_path(),
        path,
        method,
        body,
        Duration::from_secs(30),
    )
    .await
}

fn result(status: &str, manifest: &Path, candidate: &Candidate, name: &str, next: &str) -> Value {
    json!({"workflow_status":status,"instance":host_platform::config_path(),"manifest":manifest,
        "project_name":name,"source_status":candidate.status(),"candidate":candidate,
        "adopted":false,"effective":"unchecked","runtime":"unchecked","next_action":next})
}

fn show_result(view: &Value) -> Result<(), Error> {
    if operator_output::json_requested() {
        operator_output::json(view)?;
    } else {
        println!(
            "Project {}: {}",
            text(&view["project_name"]),
            text(&view["workflow_status"])
        );
        for key in [
            "adopted",
            "effective",
            "runtime",
            "approval_id",
            "operation_id",
            "next_action",
            "error",
        ] {
            if !view[key].is_null() {
                if key == "runtime" && view[key]["agents"].is_array() {
                    super::lifecycle::report(&view[key])?;
                    continue;
                }
                if key == "next_action"
                    && view["runtime"]["agents"].is_array()
                    && view[key] == view["runtime"]["next_action"]
                {
                    continue;
                }
                println!("{}: {}", key.replace('_', " "), text(&view[key]));
            }
        }
    }
    Ok(())
}

fn summary(manifest: &Path, candidate: &Candidate, deployment: &Deployment) {
    println!(
        "Instance configuration: {}\nProject source: {}\nSelected deployment: {} ({})",
        operator_output::path(&host_platform::config_path()),
        operator_output::path(manifest),
        text(&deployment.name),
        text(&deployment.scope)
    );
    println!(
        "{} definitions; {} retained control inputs. Discovery applies nothing.",
        candidate.definitions.len(),
        candidate.files.len()
    );
    for (role, agent) in &deployment.agents {
        println!("  Agent {} -> {}", text(role), text(agent));
    }
    for (definition, room) in &deployment.rooms {
        println!("  Room {} -> {}", text(definition), text(room));
    }
    for (name, selection) in &candidate.selections {
        println!(
            "  {}: {} = {} (resolved from {})",
            text(name),
            text(selection.requirement.choice),
            text(
                selection
                    .value
                    .as_ref()
                    .unwrap_or(&json!(selection.service_reference))
            ),
            text(&selection.origin)
        );
        if matches!(
            selection.requirement.kind,
            RequirementKind::Mount | RequirementKind::Workspace
        ) {
            println!(
                "    {} access; guest destination {}",
                if selection.requirement.read_only {
                    "read-only"
                } else {
                    "writable"
                },
                text(&selection.requirement.destination)
            );
        }
        if selection.requirement.kind == RequirementKind::Credential {
            println!(
                "    Existing deployment credential custody reference; credential validity remains with its owner."
            );
        }
    }
    for diagnostic in &candidate.diagnostics {
        println!(
            "{}: {}: {}",
            text(&diagnostic.state),
            text(&diagnostic.source),
            text(&diagnostic.message)
        );
    }
}

fn service_handoff(project: &Adoption, assessment: &Value) -> Result<String, Error> {
    use std::os::unix::ffi::OsStringExt;
    let config = host_platform::config_path();
    let directory = assessment["deployment"]["active"]["operator_services"]
        .as_str()
        .ok_or("active instance's operator service directory is unavailable")?;
    let command = operator_output::instance_command(&config)?;
    let mut next = format!(
        "Review service changes and shared consumers for instance {}. The existing operator catalogue owns these instance-wide definitions in {}.",
        config.display(),
        directory
    );
    for file in project
        .candidate
        .files
        .values()
        .filter(|file| file.kind == Kind::Service)
    {
        let (source, path) = file
            .reference
            .split_once(':')
            .ok_or("service source reference unavailable")?;
        let source = percent_encoding::percent_decode_str(source).decode_utf8()?;
        let root = if source == "project" {
            safeyolo_project::source_root(
                project
                    .source_manifest
                    .as_deref()
                    .ok_or("project source unavailable")?,
            )
        } else {
            project
                .bindings
                .sources
                .get(source.as_ref())
                .cloned()
                .ok_or("selected service source unavailable")?
        };
        let path = root.canonicalize()?.join(std::ffi::OsString::from_vec(
            percent_encoding::percent_decode_str(path).collect(),
        ));
        let service =
            crate::services::ServiceDefinition::from_yaml(std::str::from_utf8(&file.bytes)?)?;
        next.push_str(&format!(
            " Check the reviewed source (SHA256 {}) with: {command} services check {}. After adopting those exact bytes in the operator directory, verify with: {command} services show {}.",
            file.sha256,
            crate::host_lifecycle::shell_quote(&path.to_string_lossy()),
            crate::host_lifecycle::shell_quote(&service.name),
        ));
    }
    next.push_str(" Then repeat agent launch for the same project and instance to prepare a fresh review. Independently adopted dependencies remain with their owners if later project adoption fails. No dependent policy was activated.");
    Ok(next)
}

fn prompt(message: &str) -> Result<Option<String>, Error> {
    Ok(crate::terminal_input::prompt(message)?)
}

fn choose_values(
    manifest: &Path,
    mut bindings: Bindings,
    terminal: bool,
    values: &BTreeMap<String, String>,
) -> Result<Option<(Bindings, Candidate)>, Error> {
    let mut candidate = safeyolo_project::check(manifest, bindings.clone(), &Native);
    // Explicit overrides also pass the field-specific resolver, including fixed
    // choices. They never become arbitrary native configuration overrides.
    for (name, value) in values {
        let selection = candidate
            .selections
            .get(name)
            .ok_or_else(|| format!("unknown project setting {name}"))?;
        let value = choices::value(&selection.requirement, value)?;
        if selection.requirement.choice != Choice::Fixed {
            bindings.values.insert(name.clone(), value);
        }
    }
    candidate = safeyolo_project::check(manifest, bindings.clone(), &Native);
    if !terminal || candidate.status() == "invalid" {
        return Ok(Some((bindings, candidate)));
    }
    loop {
        let missing_sources: std::collections::BTreeSet<_> = candidate
            .files
            .values()
            .filter(|file| file.kind == Kind::Project)
            .map(|file| {
                serde_json::from_value::<safeyolo_project::Manifest>(
                    crate::policy::parse_toml_document(std::str::from_utf8(&file.bytes)?)?,
                )
                .map_err(Error::from)
            })
            .collect::<Result<Vec<_>, Error>>()?
            .into_iter()
            .flat_map(|manifest| manifest.definitions)
            .filter_map(|definition| definition.source)
            .filter(|source| source != "project" && !bindings.sources.contains_key(source))
            .collect();
        if missing_sources.is_empty() {
            break;
        }
        for name in missing_sources {
            let Some(value) = prompt(&format!(
                "Shared source {}: existing local directory (no download; q cancels): ",
                text(&name)
            ))?
            else {
                return Ok(None);
            };
            if value == "q" {
                return Ok(None);
            }
            bindings.sources.insert(name, std::path::absolute(value)?);
        }
        candidate = safeyolo_project::check(manifest, bindings.clone(), &Native);
        if candidate.status() == "invalid" {
            return Ok(Some((bindings, candidate)));
        }
    }
    for (name, selection) in &candidate.selections {
        if selection.value.is_some()
            || selection.service_reference.is_some()
            || selection.requirement.choice == Choice::Fixed
        {
            continue;
        }
        let requirement = &selection.requirement;
        let suggestion = if requirement.kind == RequirementKind::Workspace {
            Some(
                safeyolo_project::source_root(manifest)
                    .display()
                    .to_string(),
            )
        } else {
            None
        };
        let question = format!(
            "{} ({}, {}{}): {} (q cancels): ",
            text(name),
            text(requirement.kind),
            text(requirement.choice),
            suggestion
                .as_ref()
                .map(|value| format!(", Enter selects {}", text(value)))
                .unwrap_or_default(),
            if requirement.kind == RequirementKind::Credential {
                "existing custody reference, never a secret"
            } else if requirement.kind == RequirementKind::Service {
                "local service definition file"
            } else {
                "local value"
            }
        );
        loop {
            let Some(answer) = prompt(&question)? else {
                return Ok(None);
            };
            if answer == "q" {
                return Ok(None);
            }
            let answer = if answer.is_empty() {
                suggestion.clone().unwrap_or(answer)
            } else {
                answer
            };
            if requirement.kind == RequirementKind::Service {
                let file = std::path::absolute(answer)?;
                let source = format!("selected-service-{name}");
                bindings.sources.insert(
                    source.clone(),
                    file.parent().ok_or("select a service file")?.to_owned(),
                );
                bindings.services.insert(
                    name.clone(),
                    LocalFile {
                        source,
                        path: file.file_name().ok_or("select a service file")?.into(),
                    },
                );
                break;
            }
            match choices::value(requirement, &answer) {
                Ok(value) => {
                    bindings.values.insert(name.clone(), value);
                    break;
                }
                Err(error) => println!("{}", text(error)),
            }
        }
    }
    candidate = safeyolo_project::check(manifest, bindings.clone(), &Native);
    Ok(Some((bindings, candidate)))
}

async fn saved(name: &str) -> Result<Option<Adoption>, Error> {
    let path = host_agents::policy_path()?;
    let source = match std::fs::read_to_string(path) {
        Ok(source) => source,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let policy = crate::policy::parse_toml_document(&source)?;
    if policy
        .get("project_bindings")
        .and_then(|b| b.get(name))
        .is_none()
    {
        return Ok(None);
    }
    let view = admin(&selected_path(name), Method::GET, Value::Null).await?;
    Ok(Some(serde_json::from_value(
        view["assessment"]["project"].clone(),
    )?))
}

fn saved_bindings(current: &Candidate, previous: &Adoption) -> Bindings {
    let mut bindings = previous.bindings.clone();
    bindings.values.retain(|name, value| {
        current.selections.get(name).is_some_and(|s| {
            s.requirement.choice != Choice::Fixed || s.requirement.value.as_ref() == Some(value)
        }) && current
            .selections
            .get(name)
            .zip(previous.candidate.selections.get(name))
            .is_some_and(|(a, b)| a.requirement.kind == b.requirement.kind)
    });
    bindings.services.retain(|name, _| {
        current
            .selections
            .get(name)
            .is_some_and(|s| s.requirement.kind == RequirementKind::Service)
    });
    bindings
}

fn choose_agents(
    candidate: &Candidate,
    options: &Options,
    previous: Option<&Adoption>,
    terminal: bool,
) -> Result<Option<Deployment>, Error> {
    let inventory = host_agents::list()?;
    let mut deployment = Deployment {
        name: options.project_name.clone().unwrap_or_default(),
        ..Deployment::default()
    };
    deployment.scope = options
        .scope
        .clone()
        .or_else(|| previous.map(|p| p.deployment.scope.clone()))
        .unwrap_or_default();
    deployment.agents = previous
        .map(|p| p.deployment.agents.clone())
        .unwrap_or_default();
    deployment.agents.extend(options.agents.clone());
    deployment.rooms = previous
        .map(|p| p.deployment.rooms.clone())
        .unwrap_or_default();
    deployment.rooms.extend(options.rooms.clone());
    let mut roles = choices::agent_roles(candidate)?;
    roles.extend(deployment.agents.keys().cloned());
    if roles.is_empty() && deployment.agents.is_empty() {
        roles.insert("agent".into());
    }
    if options.name.is_some() && roles.len() != 1 {
        return Err("--name needs one project role; use --agent ROLE=EXISTING to select each role explicitly".into());
    }
    if roles.len() == 1
        && let Some(name) = &options.name
    {
        if options
            .agents
            .get(roles.first().unwrap())
            .is_some_and(|selected| selected != name)
        {
            return Err("conflicting agent selections: --name and --agent select different existing agents; choose one exact target before review".into());
        }
        deployment
            .agents
            .insert(roles.first().unwrap().clone(), name.clone());
    }
    for role in roles {
        if deployment
            .agents
            .get(&role)
            .is_some_and(|name| inventory.iter().any(|a| &a.name == name))
        {
            continue;
        }
        deployment.agents.remove(&role);
        if !terminal || inventory.is_empty() {
            return Ok(Some(deployment));
        }
        println!(
            "Select the existing agent for {} in {}:",
            text(&role),
            operator_output::path(&host_platform::config_dir())
        );
        for (index, agent) in inventory.iter().enumerate() {
            println!(
                "  {}. {} — workspace {}",
                index + 1,
                text(&agent.name),
                text(&agent.folder)
            );
        }
        loop {
            let Some(answer) = prompt("Agent number (q cancels): ")? else {
                return Ok(None);
            };
            if answer == "q" {
                return Ok(None);
            }
            if let Some(agent) = answer
                .parse::<usize>()
                .ok()
                .and_then(|n| n.checked_sub(1))
                .and_then(|n| inventory.get(n))
            {
                deployment.agents.insert(role.clone(), agent.name.clone());
                break;
            }
            println!("Choose a displayed number; the displayed selection is unchanged.");
        }
    }
    // Explicit selections must exist too. The adoption owner checks durable
    // identities and current authority again before retaining/applying them.
    Ok(Some(deployment))
}

async fn review(input: &super::AdoptionRequest, recovered: Option<Value>) -> Result<Value, Error> {
    let path = format!("/admin/approvals/{}", input.operation_id);
    if let Some(view) = recovered {
        return Ok(view);
    }
    match admin("/admin/project/review", Method::POST, json!(input)).await {
        Ok(view) => Ok(view),
        Err(error) => {
            // Reconcile exactly once. A read cannot retry the original effect.
            if let Ok(view) = admin(&path, Method::GET, Value::Null).await
                && view["assessment"]["project"] == json!(input.project)
            {
                return Ok(view);
            }
            Err(format!("project review outcome unknown: {error}; inspect original operation {} in this same instance before another attempt",input.operation_id).into())
        }
    }
}

/// None preserves the ordinary launch path when no manifest is selected.
pub(crate) async fn launch(args: &[String]) -> Result<Option<i32>, Error> {
    if args == ["--help"] {
        return Ok(None);
    }
    let options = Options::parse(args)?;
    if options.no_project {
        if options.project_options() {
            return Err("--no-project conflicts with project selections".into());
        }
        return crate::host_launch::run(&options.ordinary).await.map(Some);
    }
    let recovered = if let Some(operation) = &options.operation {
        if !crate::agent_api::valid_request_id(operation) {
            return Err("operation ID must be req- followed by 32 hexadecimal characters".into());
        }
        Some(
            admin(
                &format!("/admin/approvals/{operation}"),
                Method::GET,
                Value::Null,
            )
            .await?,
        )
    } else {
        None
    };
    let retained = recovered
        .as_ref()
        .map(|view| serde_json::from_value::<Adoption>(view["assessment"]["project"].clone()))
        .transpose()?;
    let saved_workspace = if options.workspace.is_none() {
        options
            .name
            .as_ref()
            .map(|name| {
                host_agents::list().map(|agents| {
                    agents
                        .into_iter()
                        .find(|a| &a.name == name)
                        .and_then(|a| a.folder)
                        .map(PathBuf::from)
                })
            })
            .transpose()?
            .flatten()
    } else {
        None
    };
    let workspace = options
        .workspace
        .as_deref()
        .or(saved_workspace.as_deref())
        .unwrap_or(Path::new("."));
    let explicit = options
        .manifest
        .as_deref()
        .or_else(|| retained.as_ref().and_then(|p| p.source_manifest.as_deref()));
    let Some(manifest) = choices::discover(workspace, explicit)? else {
        if options.project_options() {
            return Err(
                "no project manifest in the selected workspace; select --project FILE explicitly"
                    .into(),
            );
        }
        return Ok(None);
    };
    let terminal = std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
        && !operator_output::json_requested();
    let name = options
        .project_name
        .clone()
        .or_else(|| retained.as_ref().map(|p| p.deployment.name.clone()))
        .unwrap_or_else(|| {
            safeyolo_project::source_root(&manifest)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("project")
                .into()
        });
    let source = safeyolo_project::check(&manifest, Bindings::default(), &Native);
    let previous = match saved(&name).await {
        Ok(previous) => previous,
        Err(error) => {
            let mut view = result(
                "target_unavailable",
                &manifest,
                &source,
                &name,
                "Repair access to this selected instance's project/approval owner, then repeat launch for the same manifest. Source findings do not establish deployment authority or readiness; no effect was submitted.",
            );
            view["error"] = json!(error.to_string());
            show_result(&view)?;
            return Ok(Some(2));
        }
    };
    if let Some(previous) = &previous
        && previous.source_manifest.as_ref() != Some(&manifest)
        && options.project_name.is_none()
    {
        let view = result(
            "deployment_selection_required",
            &manifest,
            &source,
            &name,
            "This project name is already bound to another source. Select --project-name NAME deliberately to update it, or choose another deployment name.",
        );
        show_result(&view)?;
        return Ok(Some(2));
    }
    let selections = retained.as_ref().or(previous.as_ref());
    let mut bindings = selections
        .map(|p| saved_bindings(&source, p))
        .unwrap_or_default();
    if options.bindings.is_some() {
        bindings = super::load_bindings(options.bindings.as_deref())?;
    }
    let Some((bindings, candidate)) =
        choose_values(&manifest, bindings, terminal, &options.values)?
    else {
        show_result(&result(
            "cancelled",
            &manifest,
            &source,
            &name,
            "No project review or deployment change was submitted.",
        ))?;
        return Ok(Some(0));
    };
    if candidate.status() != "resolved" {
        if !operator_output::json_requested() {
            summary(
                &manifest,
                &candidate,
                &Deployment {
                    name: name.clone(),
                    ..Deployment::default()
                },
            );
        }
        show_result(&result(
            candidate.status(),
            &manifest,
            &candidate,
            &name,
            "Resolve the named source findings using --bindings FILE or --set NAME=VALUE, then repeat launch for this manifest and instance. No source was acquired or authority applied.",
        ))?;
        return Ok(Some(candidate.exit_code()));
    }
    let Some(mut deployment) = choose_agents(&candidate, &options, selections, terminal)? else {
        show_result(&result(
            "cancelled",
            &manifest,
            &candidate,
            &name,
            "No project review or deployment change was submitted.",
        ))?;
        return Ok(Some(0));
    };
    deployment.name = name.clone();
    deployment.services = super::selected_services(&candidate)?;
    let required_roles = choices::agent_roles(&candidate)?;
    let inventory = host_agents::list()?;
    if deployment.agents.is_empty()
        || required_roles
            .iter()
            .any(|role| !deployment.agents.contains_key(role))
        || deployment
            .agents
            .values()
            .any(|name| !inventory.iter().any(|agent| &agent.name == name))
    {
        let mut view = result(
            "agent_selection_required",
            &manifest,
            &candidate,
            &name,
            "Select existing agents with --agent ROLE=NAME (or --name NAME for one role). New agent/Factory preparation requires the project lifecycle setup owner; no deployment change was submitted.",
        );
        view["deployment"] = json!(deployment);
        view["available_agents"] = json!(
            inventory
                .iter()
                .map(|a| json!({"name":a.name,"id":a.id,"workspace":a.folder}))
                .collect::<Vec<_>>()
        );
        show_result(&view)?;
        return Ok(Some(2));
    }
    let operation = options
        .operation
        .clone()
        .unwrap_or_else(|| format!("req-{}", uuid::Uuid::new_v4().simple()));
    if !crate::agent_api::valid_request_id(&operation) {
        return Err("operation ID must be req- followed by 32 hexadecimal characters".into());
    }
    if !operator_output::json_requested() {
        summary(&manifest, &candidate, &deployment);
    }
    eprintln!(
        "Project review operation: {operation}; instance {}. After a lost reply use agent launch with --operation-id {operation} and the same selections.",
        operator_output::path(&host_platform::config_path())
    );
    let project = Adoption {
        candidate: candidate.clone(),
        deployment: deployment.clone(),
        bindings: bindings.clone(),
        source_manifest: Some(manifest.clone()),
    };
    let input = super::AdoptionRequest {
        operation_id: operation.clone(),
        project,
        expected_revision: previous.as_ref().map(Adoption::revision),
        retire: false,
    };
    let mut outcome = result(
        "unknown",
        &manifest,
        &candidate,
        &name,
        "Inspect the original project review in this instance before another attempt.",
    );
    outcome["operation_id"] = json!(operation);
    outcome["deployment"] = json!(deployment);
    outcome["source_changes"] = json!(choices::source_changes(
        &candidate,
        previous.as_ref().map(|p| &p.candidate)
    ));
    if let Some(view) = &recovered
        && view["assessment"]["project"] != json!(input.project)
    {
        outcome["workflow_status"] = json!("selection_changed");
        outcome["review"] = view.clone();
        outcome["next_action"] = json!(
            "The original review belongs to different source or selections. Resume its retained selections, or omit --operation-id to prepare a fresh current review. No decision or start was sent."
        );
        show_result(&outcome)?;
        return Ok(Some(2));
    }
    let mut view = match review(&input, recovered).await {
        Ok(view) => view,
        Err(error) => {
            outcome["error"] = json!(error.to_string());
            show_result(&outcome)?;
            return Ok(Some(2));
        }
    };
    outcome["review"] = view.clone();
    outcome["approval_id"] = view["approval_id"].clone();
    let service_adoption_required = view["status"] == "dependency_adoption_required";
    if terminal && (view["status"] == "pending" || service_adoption_required) {
        crate::operator_commands::show_policy_assessment(&view["assessment"]);
        if service_adoption_required {
            println!(
                "Complete available control source (proposed data; this launch has adopted no service):"
            );
            crate::operator_commands::show_evidence_fields(&outcome["source_changes"], 2);
        } else {
            println!(
                "Changed control source (proposed data; v shows complete available before/after text):"
            );
            for change in outcome["source_changes"].as_array().into_iter().flatten() {
                println!(
                    "  {} ({}): {} -> {}",
                    text(&change["reference"]),
                    text(&change["selection_kind"]),
                    text(&change["before"]["sha256"]),
                    text(&change["after"]["sha256"])
                );
            }
        }
    }
    if view["status"] == "pending" {
        let decision = if options.review_only {
            Some("defer".into())
        } else if let Some(decision) = &options.decision {
            Some(decision.clone())
        } else if terminal {
            loop {
                let answer = prompt(
                    "Project decision [a approve, r decline, d defer, v source details, q cancel]: ",
                )?;
                match answer.as_deref() {
                    Some("a") => break Some("approve".into()),
                    Some("r") => break Some("reject".into()),
                    Some("d") => break Some("defer".into()),
                    Some("v") => {
                        crate::operator_commands::show_evidence_fields(
                            &outcome["source_changes"],
                            2,
                        );
                        println!(
                            "Binary inputs have retained digests and lengths; text changes are unavailable for binary content."
                        );
                    }
                    Some("q") | None => break None,
                    _ => println!("Choose a, r, d, v or q."),
                }
            }
        } else {
            Some("defer".into())
        };
        if matches!(decision.as_deref(), Some("approve" | "reject")) {
            let current = safeyolo_project::check(&manifest, bindings, &Native);
            if decision.as_deref() == Some("approve")
                && (current.candidate_id != candidate.candidate_id
                    || current.status() != "resolved")
            {
                outcome["workflow_status"] = json!("stale");
                outcome["next_action"] = json!(
                    "Project source changed during review. Repeat launch for the same manifest and instance to review the current candidate; no decision was sent."
                );
                show_result(&outcome)?;
                return Ok(Some(2));
            }
            view = match crate::operator_commands::resolve_preview(
                &host_platform::config_dir(),
                &view,
                decision.as_deref().unwrap(),
                None,
                Some("apply"),
            )
            .await
            {
                Ok(view) => view,
                Err(error) => {
                    outcome["error"] = json!(error.to_string());
                    show_result(&outcome)?;
                    return Ok(Some(2));
                }
            };
        } else {
            outcome["workflow_status"] = json!(if decision.is_none() {
                "cancelled"
            } else if options.review_only {
                "reviewed"
            } else {
                "deferred"
            });
            outcome["next_action"] = json!(format!(
                "Review retained operation {operation} for this instance. Repeat agent launch with --operation-id {operation} and the same selections to decide; no authority or runtime was changed."
            ));
            show_result(&outcome)?;
            return Ok(Some(if options.review_only || terminal {
                0
            } else {
                2
            }));
        }
    }
    outcome["review"] = view.clone();
    outcome["workflow_status"] = view
        .get("project_status")
        .cloned()
        .unwrap_or_else(|| view["status"].clone());
    outcome["adopted"] =
        json!(view["status"] == "approved" && view["result"]["status"] == "active");
    outcome["effective"] = view["result"]["status"].clone();
    // A fresh unchanged review has matched the project against current saved
    // policy. Host startup can add network slots after the original adoption.
    let unchanged_project_is_active = view["project_status"] == "unchanged"
        && view["observed_policy_state"]["saved_matches_active"] == true;
    if unchanged_project_is_active {
        super::lifecycle::check_agent_bindings(&host_platform::config_path(), &name).await?;
    }
    if outcome["adopted"] == true
        && !unchanged_project_is_active
        && view["observed_policy_state"]["recorded_result_is_current"] != true
    {
        outcome["effective"] = json!("changed_since_adoption");
        outcome["workflow_status"] = json!("current_review_required");
        outcome["next_action"] = json!(
            "The recorded adoption completed, but current policy differs. Repeat launch for this same source and instance without --operation-id to review current authority; no start or policy effect was replayed."
        );
        show_result(&outcome)?;
        return Ok(Some(2));
    }
    if outcome["adopted"] != true {
        outcome["next_action"] = if service_adoption_required {
            json!(service_handoff(&input.project, &view["assessment"])?)
        } else {
            view.get("next_action").or_else(||view["result"].get("next_action")).cloned().unwrap_or_else(||json!("Inspect this retained review in the same instance; no agent start was attempted."))
        };
        show_result(&outcome)?;
        return Ok(Some(if view["status"] == "rejected" { 0 } else { 2 }));
    }
    if options.review_only || options.decision.as_deref() == Some("defer") {
        outcome["next_action"] = json!(
            "Project is already adopted. Repeat launch without --review-only to use its existing lifecycle owner."
        );
        show_result(&outcome)?;
        return Ok(Some(0));
    }
    // Preparation, Factory activation and brief seeding stay with the same
    // lifecycle owner as explicit project prepare/run commands.
    if deployment.agents.len() != 1
        || candidate
            .files
            .values()
            .any(|f| matches!(f.kind, Kind::Factory | Kind::Brief | Kind::Configuration))
    {
        let mut ordinary = options.ordinary.clone();
        if let Some(index) = options.workspace_argument {
            ordinary.remove(index);
        }
        // Validate explicit harness/launcher/authentication choices through the
        // ordinary owner before setup effects. Each role keeps its own binding.
        let selected = deployment.agents.values().try_for_each(|name| {
            let mut args = ordinary.clone();
            if options.name.is_none() {
                args.extend(["--name".into(), name.clone()]);
            }
            crate::host_launch::project_agent(&args, name).map(|_| ())
        });
        let runtime = match selected {
            Ok(()) => {
                let mut words = vec!["run".into(), deployment.name.clone()];
                if options.fresh {
                    words.push("--confirm-fresh-identity".into());
                }
                super::lifecycle::execute(
                    &host_platform::config_path(),
                    &words,
                    ordinary
                        .iter()
                        .any(|arg| arg == "--dangerously-allow-unowned"),
                )
                .await
            }
            Err(error) => Err(error),
        };
        outcome["runtime"] = runtime.unwrap_or_else(|error| json!({
            "status":"incomplete", "error":error.to_string(),
            "next_action":format!("Inspect project show {} in this same instance before another launch; the adoption and any completed preparation are retained.", deployment.name)
        }));
        outcome["workflow_status"] = outcome["runtime"]["status"].clone();
        outcome["next_action"] = outcome["runtime"]["next_action"].clone();
        let ready = outcome["workflow_status"] == "ready";
        show_result(&outcome)?;
        return Ok(Some(if ready { 0 } else { 2 }));
    }
    let selected = deployment.agents.values().next().unwrap();
    let mut ordinary = options.ordinary.clone();
    // FOLDER selected discovery. The reviewed workspace may be a deliberately
    // different private binding; ordinary launch must use that saved choice.
    if let Some(index) = options.workspace_argument {
        ordinary.remove(index);
    }
    if options.name.as_ref().is_some_and(|name| name != selected) {
        return Err("selected --name differs from the reviewed agent; repeat launch with one exact selection".into());
    }
    if options.name.is_none() {
        ordinary.extend(["--name".into(), selected.clone()]);
    }
    if !terminal {
        let runtime = match crate::host_launch::project_agent(&ordinary, selected) {
            Ok((agent, allow_unowned)) => {
                match crate::host_lifecycle::start(&agent, "start", None, None, allow_unowned).await
                {
                    Ok(runtime) => runtime,
                    Err(error) => json!({"error":error.to_string()}),
                }
            }
            Err(error) => json!({"error":error.to_string()}),
        };
        let failed = runtime.get("error").is_some()
            || runtime["status_code"].as_i64().is_some_and(|s| s >= 400);
        outcome["runtime"] = runtime;
        outcome["workflow_status"] = json!(if failed {
            "startup_failed"
        } else {
            "start_result"
        });
        outcome["next_action"] = if failed {
            json!(format!(
                "Inspect agent diagnostics for {selected} in this same instance before another start; the project adoption is retained."
            ))
        } else {
            Value::Null
        };
        show_result(&outcome)?;
        return Ok(Some(if failed { 2 } else { 0 }));
    }
    outcome["next_action"] = Value::Null;
    show_result(&outcome)?;
    crate::host_launch::run(&ordinary).await.map(Some)
}
