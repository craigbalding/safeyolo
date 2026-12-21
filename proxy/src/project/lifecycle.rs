//! Adopted input reaches the existing host lifecycle owners here. No checkout
//! file is reopened to authorize setup, launch, contracts or live brief changes.
use super::*;
use crate::{coord_rooms, factory, host_agents, host_lifecycle, host_platform};
use safeyolo_project::{RequirementKind, lifecycle as checks};
use std::collections::BTreeSet;

fn command(config: &Path, words: &[&str]) -> Result<String, Error> {
    Ok(
        std::iter::once(crate::operator_output::instance_command(config)?)
            .chain(words.iter().map(|word| host_lifecycle::shell_quote(word)))
            .collect::<Vec<_>>()
            .join(" "),
    )
}

async fn adopted(config: &Path, name: &str) -> Result<(Adoption, Value, Option<String>), Error> {
    let view = crate::native_client::admin(
        config,
        &format!("/admin/project/{}", crate::coord_tools::segment(name)),
        hyper::Method::GET,
        Value::Null,
        std::time::Duration::from_secs(5),
    )
    .await?;
    if view["status"] != "approved" || view["control_status"] != "retained" {
        return Err(
            "select a currently adopted project with retained controls; inspect project show"
                .into(),
        );
    }
    if view["observed_policy_state"]["saved_matches_active"] != true {
        return Err("saved and active policy differ; reconcile policy show before project preparation or start".into());
    }
    let project: Adoption = serde_json::from_value(view["assessment"]["project"].clone())?;
    project.candidate.verify()?;
    Ok((
        project,
        view["agent_bindings"].clone(),
        view["provenance"]["deployment_id"]
            .as_str()
            .map(str::to_owned),
    ))
}

fn selected_agents(
    project: &Adoption,
    identities: &Value,
) -> Result<Vec<(String, host_agents::Agent)>, Error> {
    let configured = host_agents::list()?;
    let requested = checks::agent_settings(&project.candidate, &project.deployment)?;
    let path = host_agents::policy_path()?;
    let current = crate::policy::parse_toml_document(&std::fs::read_to_string(path)?)?;
    let mut result = Vec::new();
    for (logical, actual) in &project.deployment.agents {
        let id = identities[logical]["agent_id"]
            .as_str()
            .ok_or("adopted durable agent identity is unavailable")?;
        let agent = configured.iter().find(|agent|agent.name == *actual).ok_or_else(||format!("bound agent {actual} is missing; inspect the deployment before reviewing another binding"))?;
        checks::check_agent(
            logical,
            actual,
            id,
            &current["agents"][actual],
            &requested[actual],
            host_agents::CONFIGURATION_FIELDS,
        )?;
        result.push((logical.clone(), agent.clone()));
    }
    Ok(result)
}

pub(super) async fn check_agent_bindings(config: &Path, name: &str) -> Result<(), Error> {
    let (project, identities, _) = adopted(config, name).await?;
    selected_agents(&project, &identities)?;
    Ok(())
}

fn brief_room<'a>(project: &'a Adoption, definition: &str) -> Result<&'a str, Error> {
    project.deployment.rooms.get(definition).map(String::as_str)
        .ok_or_else(||format!("brief {definition} needs a selected room; use project review --room {definition}=ROOM and adopt that binding").into())
}

fn brief_input<'a>(project: &'a Adoption, definition: &str) -> Result<&'a str, Error> {
    let file = project
        .candidate
        .definitions
        .get(definition)
        .and_then(|key| project.candidate.files.get(key))
        .filter(|file| file.kind == Kind::Brief)
        .ok_or("select a declared brief definition")?;
    text(&file.bytes)
}

fn seed_briefs(root: &Path, project: &Adoption, results: &mut Vec<Value>) -> Result<(), Error> {
    for (name, key) in &project.candidate.definitions {
        if project.candidate.files[key].kind != Kind::Brief {
            continue;
        }
        let room = brief_room(project, name)?;
        let source = brief_input(project, name)?;
        let mut current = coord_rooms::brief::read(root, room)?;
        if current["revision"] == 0 {
            let operation = format!(
                "project-{}",
                safeyolo_project::digest(&serde_json::to_vec(
                    &json!({"project":project.deployment.name,"brief":name,"room":room,"markdown":source,"expected_revision":0})
                )?)
            );
            current = coord_rooms::brief::set(root, room, source, 0, Some(&operation))?;
        }
        current.as_object_mut().unwrap().remove("markdown");
        current["definition"] = json!(name);
        current["source"] =
            json!("current operator-owned room brief; later live revisions are preserved");
        results.push(current);
    }
    for (name, selection) in &project.candidate.selections {
        if selection.requirement.kind != RequirementKind::Brief {
            continue;
        }
        let room = selection
            .value
            .as_ref()
            .and_then(Value::as_str)
            .ok_or("selected brief room is missing")?;
        let mut current = coord_rooms::brief::read(root, room)?;
        if current["revision"] == 0 {
            return Err(format!("brief requirement {name}: room {room} has no live brief; use coord brief set for this room").into());
        }
        current.as_object_mut().unwrap().remove("markdown");
        current["requirement"] = json!(name);
        current["source"] = json!(selection.origin);
        results.push(current);
    }
    Ok(())
}

pub(super) fn report(value: &Value) -> Result<i32, Error> {
    if crate::operator_output::json_requested() {
        crate::operator_output::json(value)?;
    } else {
        println!(
            "Instance: {}",
            crate::operator_output::text(&value["instance_dir"])
        );
        println!(
            "Project {}: {}",
            crate::operator_output::text(&value["project"]),
            crate::operator_output::text(&value["status"])
        );
        for agent in value["agents"].as_array().into_iter().flatten() {
            println!(
                "  {} → {}: preparation={}, running={}, ready={}, pending restart={}",
                crate::operator_output::text(&agent["logical"]),
                crate::operator_output::text(&agent["name"]),
                crate::operator_output::text(&agent["preparation"]["state"]),
                crate::operator_output::text(&agent["readiness"]["running"]),
                crate::operator_output::text(&agent["readiness"]["ready"]),
                crate::operator_output::text(&agent["pending_restart"])
            );
        }
        for factory in value["factories"].as_array().into_iter().flatten() {
            println!(
                "  Factory {}: prepared={}",
                crate::operator_output::text(&factory["factory"]),
                crate::operator_output::text(&factory["prepared"])
            );
        }
        for room in value["rooms"].as_array().into_iter().flatten() {
            println!(
                "  Room {}: created={}",
                crate::operator_output::text(&room["room_name"]),
                crate::operator_output::text(&room["created"])
            );
        }
        for brief in value["briefs"].as_array().into_iter().flatten() {
            println!(
                "  Brief {}: room={}, revision={}",
                crate::operator_output::text(
                    brief.get("definition").unwrap_or(&brief["requirement"])
                ),
                crate::operator_output::text(&brief["room_id"]),
                crate::operator_output::text(&brief["revision"])
            );
        }
        if let Some(stage) = value["failed_stage"].as_str() {
            println!(
                "Failed stage: {}",
                crate::operator_output::text(&json!(stage))
            );
        }
        if let Some(error) = value["error"].as_str() {
            eprintln!("{}", crate::operator_output::text(&json!(error)));
        }
        if let Some(next) = value["next_action"].as_str() {
            println!("Next: {next}");
        }
    }
    Ok(
        if matches!(
            value["status"].as_str(),
            Some("prepared" | "ready" | "brief-updated")
        ) {
            0
        } else {
            2
        },
    )
}

fn incomplete(value: &mut Value, stage: &str, error: Error, next: String) -> Result<Value, Error> {
    value["status"] = json!("incomplete");
    value["failed_stage"] = json!(stage);
    value["error"] = json!(error.to_string());
    value["next_action"] = json!(next);
    Ok(value.take())
}

async fn observe_agents(value: &mut Value, agents: &[(String, host_agents::Agent)]) {
    for (logical, agent) in agents {
        if let Some(entry) = value["agents"].as_array_mut().and_then(|entries| {
            entries
                .iter_mut()
                .find(|entry| entry["logical"] == *logical)
        }) {
            entry["runtime"] = host_lifecycle::runtime(agent).await.unwrap_or_else(
                |error| json!({"runtime_state":"unknown","error":error.to_string()}),
            );
            entry["pending_restart"] =
                json!(checks::pending_restart(&entry["runtime"], &json!(agent)));
        }
    }
}

pub(super) async fn run(config: &Path, words: &[String]) -> Result<i32, Error> {
    report(&execute(config, words, false).await?)
}

/// Return the lifecycle observation to the caller before either CLI renders it.
pub(super) async fn execute(
    config: &Path,
    words: &[String],
    allow_unowned: bool,
) -> Result<Value, Error> {
    let [verb, name, options @ ..] = words else {
        return Err(crate::cli_spec::usage::PROJECT_PREPARE.into());
    };
    let config = std::fs::canonicalize(config)?;
    host_platform::in_config(config.clone(), async {
        let root = host_platform::config_dir();
        let (project,identities,deployment_id) = adopted(&config,name).await?;
        if verb == "brief" {
            let [definition,flag,revision] = options else {return Err(crate::cli_spec::usage::PROJECT_BRIEF.into());};
            if flag != "--expected-revision" {return Err("brief replacement requires --expected-revision".into());}
            let expected: i64 = revision.parse()?;
            let room = brief_room(&project,definition)?;
            let source = brief_input(&project,definition)?;
            let operation = format!("project-{}",safeyolo_project::digest(&serde_json::to_vec(&json!({"project":name,"brief":definition,"room":room,"expected_revision":expected,"markdown":source}))?));
            eprintln!("Brief operation: {operation}; inspect coord brief show {room} after an interrupted reply.");
            let result = coord_rooms::brief::set(&root,room,source,expected,Some(&operation))?;
            return Ok(json!({"project":name,"instance_dir":root,"status":"brief-updated","result":result}));
        }
        let fresh = options == ["--confirm-fresh-identity"] && verb == "run";
        if !options.is_empty() && !fresh {return Err(if verb == "run" {crate::cli_spec::usage::PROJECT_RUN} else {crate::cli_spec::usage::PROJECT_PREPARE}.into());}
        let mut agents = selected_agents(&project,&identities)?;
        let mut value = json!({"project":name,"instance_dir":root,"candidate_id":project.candidate.candidate_id,
            "approved_configuration":true,"status":"preparing","agents":[],"factories":[],"rooms":[],"briefs":[],
            "selections":project.candidate.selections});
        // Check platform/workspace/mount requirements before the first setup effect.
        for (_,agent) in &agents {if let Err(error) = crate::host_boot::validate(agent) {
            return incomplete(&mut value,"configuration",error,command(&config,&["agent","diagnostics",&agent.name])?);
        }}
        value["resources"] = json!(project.candidate.selections.iter().filter(|(_,selection)|selection.requirement.kind == RequirementKind::Resource)
            .map(|(name,selection)|json!({"requirement":name,"reference":selection.value,"origin":selection.origin,
                "state":"unverified","next_action":"inspect the selected resource through its existing owner before treating the project as ready"})).collect::<Vec<_>>());
        let mut factories = Vec::new();
        let mut supervised = BTreeSet::new();
        for key in project.candidate.definitions.values() {
            if project.candidate.files[key].kind != Kind::Factory {continue;}
            let snapshot = factory::project_snapshot(&root,&project.candidate,key,&project.deployment)?;
            supervised.extend(snapshot.agents());
            let prepared = factory::prepare_project(&root,&snapshot).await;
            match prepared {
                Ok(prepared) => value["factories"].as_array_mut().unwrap().push(prepared),
                Err(error) => {
                    value["factories"].as_array_mut().unwrap().push(json!({"factory":snapshot.name,"requested_snapshot":snapshot.id()?,
                        "approval":factory::approved(&root,&snapshot.name).map(|(current,_)|json!({"snapshot":current.id().ok()})).unwrap_or_else(|error|json!({"state":"unavailable","error":error.to_string()})),
                        "prepared":false}));
                    return incomplete(&mut value,"factory preparation",error,command(&config,&["factory","doctor",&snapshot.name])?);
                }
            }
            factories.push(snapshot);
        }
        for (_,agent) in &mut agents {*agent = host_agents::refresh(agent)?;}
        for (logical,agent) in &agents {
            let prepared = if supervised.contains(&agent.name) {Ok(json!({"state":"prepared","source":"Factory preparation"}))}
                else {host_agents::prepare_saved(agent).await};
            let preparation = match prepared {
                Ok(result) => result,
                Err(error) => {
                    value["agents"].as_array_mut().unwrap().push(json!({"logical":logical,"name":agent.name,"agent_id":agent.id,"preparation":{"state":"incomplete"}}));
                    observe_agents(&mut value,&agents).await;
                    return incomplete(&mut value,"agent preparation",error,command(&config,&["agent","diagnostics",&agent.name])?);
                }
            };
            let runtime = host_lifecycle::runtime(agent).await?;
            let configured = serde_json::to_value(agent)?;
            let pending = checks::pending_restart(&runtime, &configured);
            value["agents"].as_array_mut().unwrap().push(json!({"logical":logical,"name":agent.name,"agent_id":agent.id,
                "preparation":preparation,"configuration":agent,"runtime":runtime,"pending_restart":pending}));
        }
        value["effective_selections"] = json!({});
        let requested = checks::agent_settings(&project.candidate,&project.deployment)?;
        for (requirement,selection) in &project.candidate.selections {
            if selection.requirement.kind == RequirementKind::MemoryMb {
                let actual = selection.requirement.subject.as_ref().and_then(|logical|project.deployment.agents.get(logical)).ok_or("memory agent binding is missing")?;
                let agent = agents.iter().find(|(_,agent)|agent.name == *actual).ok_or("memory agent missing")?;
                let selected = json!(agent.1.memory_mb.unwrap_or(4096));
                value["effective_selections"][requirement] = json!({"value":selected,"adopted_value":selection.value,
                    "origin":if selection.value.as_ref()==Some(&selected) {selection.origin.as_str()} else {"current agent configuration"},
                    "fixed":requested[actual].get("memory_mb").is_some()});
            }
        }
        // Ordinary projects may seed rooms too. Room creation and attribution stay
        // with Coord; an existing live brief is never an implicit replacement.
        if project.deployment.rooms.keys().any(|definition|project.candidate.definitions.get(definition).is_some_and(|key|project.candidate.files[key].kind == Kind::Brief))
            && let Err(error) = coord_rooms::start(&root,None,None,None).await {
            return incomplete(&mut value,"brief",error,format!("Inspect {} and repair the reported Coord error, then resume {}.",
                command(&config,&["coord","status"])?,command(&config,&["project","prepare",name])?));
        }
        for (definition,room) in &project.deployment.rooms {
            if project.candidate.definitions.get(definition).is_some_and(|key|project.candidate.files[key].kind == Kind::Brief) {
                match coord_rooms::create_named_room(&root,room,None,deployment_id.as_deref()).await {
                    Ok(created) => value["rooms"].as_array_mut().unwrap().push(created),
                    Err(error) => return incomplete(&mut value,"brief",error,format!("Inspect {} for room {} and repair the reported error, then resume {}.",
                        command(&config,&["coord","room","list"])?,host_lifecycle::shell_quote(room),command(&config,&["project","prepare",name])?)),
                }
            }
        }
        if let Err(error) = seed_briefs(&root,&project,value["briefs"].as_array_mut().unwrap()) {
            return incomplete(&mut value,"brief",error,format!("Inspect the retained room/brief observations and {} in this same instance; repair the reported brief error before resuming {}.",
                command(&config,&["project","show",name])?,command(&config,&["project","prepare",name])?));
        }
        if verb == "prepare" {value["status"]=json!("prepared");return Ok(value);}
        for snapshot in &factories {
            match factory::run_project(&root,snapshot,fresh).await {
                Ok(ready) => {
                    let entry = value["factories"].as_array_mut().unwrap().iter_mut().find(|entry|entry["factory"] == snapshot.name).unwrap();
                    entry["readiness"]=ready;
                }
                Err(error) => {
                    let entry = value["factories"].as_array_mut().unwrap().iter_mut().find(|entry|entry["factory"] == snapshot.name).unwrap();
                    entry["readiness"]=factory::doctor(&root,snapshot).await.unwrap_or_else(|error|json!({"status":"unknown","error":error.to_string()}));
                    observe_agents(&mut value,&agents).await;
                    return incomplete(&mut value,"factory start",error,command(&config,&["factory","doctor",&snapshot.name])?);
                }
            }
        }
        let mut ready = value["resources"].as_array().unwrap().is_empty();
        for (logical,agent) in &agents {
            if !supervised.contains(&agent.name) {
                let check = || selected_agents(&project,&identities).map(|_|());
                let started = host_lifecycle::start_authorized(agent,"start",None,None,allow_unowned,&check,host_lifecycle::PolicySource::Saved).await.and_then(|observation| {
                    if !host_lifecycle::reuses_current_launch(&observation)
                        && let Some(error)=observation["error"].as_str().filter(|error|!error.is_empty()) {return Err(error.to_owned().into());}
                    Ok(observation)
                });
                if let Err(error) = started {
                    observe_agents(&mut value,&agents).await;
                    return incomplete(&mut value,"agent start",error,command(&config,&["agent","diagnostics",&agent.name])?);
                }
            }
            let mut runtime = host_lifecycle::runtime(agent).await?;
            let deadline = tokio::time::Instant::now()+std::time::Duration::from_secs(5);
            while matches!(runtime["agent_state"].as_str(),Some("starting"|"launching")) && tokio::time::Instant::now()<deadline {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                runtime=host_lifecycle::runtime(agent).await?;
            }
            let authentication = if supervised.contains(&agent.name) {
                json!({"configuration":"none","source":"successful Factory harness/login preflight"})
            } else if runtime["harness"] == "shell" {
                json!({"configuration":"none","source":"native shell harness requires no model authentication"})
            } else {crate::host_client_auth::report(agent).await.unwrap_or_else(|error|json!({"state":"unavailable","error":error.to_string()}))};
            let entry = value["agents"].as_array_mut().unwrap().iter_mut().find(|entry|entry["logical"] == *logical).unwrap();
            entry["runtime"]=runtime.clone();
            entry["pending_restart"]=json!(checks::pending_restart(&runtime,&entry["configuration"]));
            entry["readiness"] = checks::readiness(&runtime,&authentication);
            entry["authentication"]=authentication;
            if entry["pending_restart"] == true {entry["readiness"]["ready"]=json!(false);}
            if runtime["runtime_state"] == "running" && !runtime["launch_configuration"].is_object() {
                entry["running_configuration"] = json!("unverified; launch predates configuration capture");
                entry["readiness"]["ready"] = json!(false);
            }
            ready &= entry["readiness"]["ready"] == true;
        }
        value["status"]=json!(if ready {"ready"} else {"incomplete"});
        if !ready {
            value["failed_stage"]=json!("readiness");
            value["next_action"]=json!(if let Some((_,agent))=agents.iter().find(|(logical,_)|value["agents"].as_array().unwrap().iter().any(|entry|entry["logical"] == *logical && entry["readiness"]["ready"] != true)) {
                command(&config,&["agent","diagnostics",&agent.name])?
            } else {"Verify the selected resource references with their existing owner, then repeat this project run command.".into()});
        }
        Ok(value)
    }).await
}
