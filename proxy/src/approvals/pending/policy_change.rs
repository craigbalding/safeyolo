//! Exact human decisions over retained policy candidates. Private bytes live
//! with pending approvals; the policy file remains the authoritative source.
use super::*;
use crate::{
    host_runs::AgentRun,
    policy::snapshot::{RetainedPolicySnapshot, source_revision},
    services::effects::policy::Candidate,
};
use zeroize::{Zeroize, Zeroizing};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Submission {
    pub operation_id: String,
    pub candidate: Candidate,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Retained {
    snapshot: RetainedPolicySnapshot,
    candidate: Candidate,
    materialized: String,
    assessment: Value,
    #[serde(default)]
    project: Option<crate::project::Adoption>,
    #[serde(default)]
    project_changes: Vec<safeyolo_project::reconciliation::Change>,
    #[serde(default)]
    retiring: bool,
}

impl Drop for Retained {
    fn drop(&mut self) {
        self.materialized.zeroize();
        crate::credentials::wipe_json(&mut self.assessment);
    }
}

fn retained(writer: &Writer, record: &Record) -> Result<Retained> {
    let adopted_project =
        record.status == "approved" && record.authority.action["project_revision"].is_string();
    if record.authority.action["kind"] != "policy_change"
        || !adopted_project
            && record
                .authority
                .expires_at
                .as_deref()
                .is_some_and(|expiry| expired_at(Some(expiry), time::OffsetDateTime::now_utc()))
        || !adopted_project
            && record
                .decided_at
                .is_some_and(|at| results::now() >= at.saturating_add(results::RETAIN_SECONDS))
    {
        return Err(invalid("retained policy candidate unavailable or expired"));
    }
    let encoded: Option<String> = writer
        .approvals()
        .connect()?
        .query_row(
            "SELECT record FROM policy_snapshots WHERE approval_id=?1",
            [&record.approval_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(unavailable)?;
    let encoded =
        Zeroizing::new(encoded.ok_or_else(|| invalid("retained policy candidate unavailable"))?);
    let retained: Retained = serde_json::from_str(&encoded).map_err(unavailable)?;
    if retained
        .project
        .as_ref()
        .map(|project| project.revision())
        .as_deref()
        != record.authority.action["project_revision"].as_str()
        || source_revision(&retained.candidate.source)
            != record.authority.action["candidate_revision"]
        || source_revision(&retained.materialized)
            != record.authority.action["materialized_revision"]
        || !retained
            .snapshot
            .matches_reference(&record.authority.action["base"])
        || digest(&retained.assessment["input_identity"])
            != record.authority.action["assessment_id"]
    {
        return Err(invalid(
            "retained candidate differs from the reviewed identity",
        ));
    }
    Ok(retained)
}

fn current_grants(policy: &Policy, grants: &[crate::grants::Grant]) -> Vec<crate::grants::Grant> {
    grants
        .iter()
        .filter(|grant| {
            !grant.is_expired(time::OffsetDateTime::now_utc())
                && grant.work_binding_active(Some(policy))
                && grant.delegated.as_ref().is_none_or(|encoded| {
                    serde_json::from_str::<crate::policy::delegation::IssuedAccess>(encoded)
                        .is_ok_and(|issued| issued.active(policy))
                })
        })
        .cloned()
        .collect()
}

fn review(
    retained: &Retained,
    policy: &Policy,
    saved: &str,
    grants: &[crate::grants::Grant],
    restore: bool,
    config: &crate::Config,
) -> Result<Value> {
    let mut assessment = policy_assessment::operator_materialized(
        &retained.snapshot,
        &retained.candidate,
        policy,
        saved,
        &current_grants(policy, grants),
        restore.then_some(retained.materialized.as_str()),
        None,
    )?;
    if let Some(project) = &retained.project {
        if !retained.retiring {
            crate::project::validate_adoption(project, policy)
                .map_err(|error| invalid(error.to_string()))?;
            crate::project::require_adopted_services(project, policy)
                .map_err(|error| invalid(error.to_string()))?;
        }
        assessment["project"] = serde_json::to_value(project).map_err(unavailable)?;
        assessment["project_action"] = json!(if retained.retiring { "retire" } else { "adopt" });
        assessment["project_contributions"] = json!(retained.project_changes.iter().map(|change|
            json!({"path":change.path,"ownership":if change.before.is_none(){"created"}else{"modified"}})).collect::<Vec<_>>());
        assessment["deployment"] = crate::project::deployment_view(config).map_err(unavailable)?;
        assessment["input_identity"]["deployment"] = json!(digest(&assessment["deployment"]));
        assessment["input_identity"]["project"] = json!(digest(&assessment["project"]));
        assessment["assessment_id"] = json!(digest(&assessment["input_identity"]));
        policy_assessment::attach_decision_record(&mut assessment);
    }
    Ok(assessment)
}

fn dependencies_ready(data: &Retained, assessment: &Value) -> bool {
    assessment["valid"] == true
        && data
            .snapshot
            .adoption_references_allowed(&data.materialized)
        && !assessment["dependencies"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|input| {
                input["status"].as_str().is_none_or(|status| {
                    status.contains("trusted_adoption_required") || status.contains("undisclosed")
                })
            })
}

fn base_current(runtime: &crate::Runtime, saved: &str, record: &Record) -> Result<bool> {
    let policy = runtime
        .policy
        .as_deref()
        .ok_or_else(|| invalid("policy unavailable"))?;
    let action = &record.authority.action;
    let requester_current = if action["initiator"] == "operator" {
        true
    } else {
        serde_json::from_value::<AgentRun>(action["run"].clone())
            .is_ok_and(|run| run.current(policy))
    };
    Ok(requester_current
        && action["base"]["instance_id"] == policy_snapshot::instance_id(&runtime.config)?
        && source_revision(saved) == action["base"]["saved_source_revision"]
        && policy.native_source_text().map(source_revision).as_deref()
            == action["base"]["active_source_revision"].as_str())
}

fn retain(
    writer: &Writer,
    policy: &Policy,
    run: &AgentRun,
    operation: &str,
    data: &Retained,
    restore_of: Option<&str>,
    host_setup_revision: Option<&str>,
) -> Result<Record> {
    let basis = json!({"base":data.snapshot.reference(),
        "candidate_revision":source_revision(&data.candidate.source),"materialized_revision":source_revision(&data.materialized),
        "assessment_id":data.assessment["assessment_id"],"restore_of":restore_of,"project":data.project.as_ref().map(|project| project.revision())});
    let revision = digest(&basis);
    let mut action = json!({"kind":"policy_change","agent":run.agent,"agent_id":run.agent_id,
        "run":if restore_of.is_some() || data.project.is_some(){Value::Null}else{json!(run)},
        "initiator":if restore_of.is_some() || data.project.is_some(){"operator"}else{"agent"},
        "basis_revision":revision,"base":basis["base"],"candidate_revision":basis["candidate_revision"],
        "materialized_revision":basis["materialized_revision"],"assessment_id":basis["assessment_id"],
        "snapshot_request_id":data.candidate.snapshot_request_id,"definition_version":data.candidate.definition_version,
        "restore_of":restore_of});
    if let Some(project) = &data.project {
        action["project_revision"] = json!(project.revision());
        action["project_action"] = json!(if data.retiring { "retire" } else { "adopt" });
    }
    if let Some(revision) = host_setup_revision {
        action["host_setup_revision"] = json!(revision);
    }
    let authority = Authority { action, revision, method:"POST".into(),scheme:"http".into(),port:None,
        resource_digest:source_revision(&data.materialized),
        options:vec![OptionScope {id:"apply".into(),effect:
            "Save and activate this exact complete local policy candidate under the current human decision. Inspect the trusted consequences and complete redacted source diff. No agent may approve it. A later restore requires a new candidate bound to its current base; policy restoration cannot undo disclosures or external effects.".into(),session_id:None,parameters:Value::Null}],
        expires_at:Some((time::OffsetDateTime::now_utc()+time::Duration::seconds(results::RETAIN_SECONDS)).format(&time::format_description::well_known::Rfc3339).map_err(unavailable)?),
        credential_bindings:Default::default() };
    let encoded = Zeroizing::new(serde_json::to_string(data).map_err(unavailable)?);
    writer
        .approvals()
        .submit_retained(authority, operation, policy, "pending", Some(&encoded))
}

pub fn submit(
    state: &crate::RuntimeState,
    writer: &Writer,
    run: &AgentRun,
    input: &Submission,
) -> Result<Record> {
    if !safeyolo_coord_client::request_ids::valid_request_id(&input.operation_id) {
        return Err(invalid("choose a req- operation_id before submitting"));
    }
    if let Some(record) = writer.approvals().get(&input.operation_id)? {
        let runtime = state.read().map_err(unavailable)?.clone();
        if !requester(&runtime, &record, run)?
            || record.authority.action["candidate_revision"]
                != source_revision(&input.candidate.source)
            || record.authority.action["snapshot_request_id"] != input.candidate.snapshot_request_id
            || record.authority.action["definition_version"] != input.candidate.definition_version
        {
            return Err(invalid(
                "changed or unavailable submission; use its original exact input",
            ));
        }
        return Ok(record);
    }
    // The same private preparation boundary authorizes source and marker use.
    policy_assessment::private(state, writer, run, &input.candidate)?;
    let snapshot = policy_assessment::snapshot(writer, &input.candidate)?;
    let materialized = snapshot
        .materialize(&input.candidate.source)
        .map_err(|_| invalid("candidate preservation failed"))?;
    let assessment = policy_assessment::operator(state, writer, &input.candidate)?;
    let runtime = state.read().map_err(unavailable)?.clone();
    let policy = runtime
        .policy
        .as_deref()
        .ok_or_else(|| invalid("policy unavailable"))?;
    if !run.current(policy)
        || snapshot.metadata["instance_id"] != policy_snapshot::instance_id(&runtime.config)?
    {
        return Err(invalid("approved snapshot unavailable"));
    }
    let data = Retained {
        snapshot,
        candidate: input.candidate.clone(),
        materialized: materialized.to_string(),
        assessment,
        project: None,
        project_changes: Vec::new(),
        retiring: false,
    };
    if !dependencies_ready(&data, &data.assessment) {
        return Err(invalid(
            "candidate is invalid or needs its existing trusted dependency adoption path; no approval was submitted",
        ));
    }
    retain(writer, policy, run, &input.operation_id, &data, None, None)
}

/// A typed trusted owner can prepare a local change without disclosing the
/// complete policy to the agent. It still uses the same retained candidate,
/// deterministic review, human decision and save/activation transaction.
pub fn submit_host_setup(
    state: &crate::RuntimeState,
    writer: &Writer,
    run: &AgentRun,
    operation_id: &str,
    setup_revision: &str,
    build: impl FnOnce(&str) -> std::result::Result<String, crate::Error>,
) -> Result<Record> {
    if !safeyolo_coord_client::request_ids::valid_request_id(operation_id) {
        return Err(invalid(
            "choose a req- operation_id before preparing host setup",
        ));
    }
    if let Some(record) = writer.approvals().get(operation_id)? {
        let runtime = state.read().map_err(unavailable)?;
        if !requester(&runtime, &record, run)?
            || record.authority.action["host_setup_revision"] != setup_revision
        {
            return Err(invalid(
                "changed host setup needs a new operation_id; read the original request",
            ));
        }
        return Ok(record);
    }
    let runtime = state.read().map_err(unavailable)?.clone();
    let policy = runtime
        .policy
        .as_deref()
        .ok_or_else(|| invalid("policy unavailable"))?;
    if !run.current(policy) {
        return Err(invalid("trusted current-run requester identity required"));
    }
    let path = runtime
        .config
        .policy_file
        .as_ref()
        .ok_or_else(|| invalid("policy source unavailable"))?;
    let source = Zeroizing::new(std::fs::read_to_string(path).map_err(unavailable)?);
    let snapshot = policy
        .full_snapshot(
            &source,
            path,
            &policy_snapshot::instance_id(&runtime.config)?,
            run,
        )
        .map_err(unavailable)?;
    let candidate = Candidate {
        snapshot_request_id: operation_id.to_owned(),
        source: build(&snapshot.disclosed_source).map_err(unavailable)?,
        definition_version: crate::definition_version().into(),
    };
    let materialized = snapshot
        .materialize(&candidate.source)
        .map_err(unavailable)?;
    let grants = runtime
        .gateway_grants
        .as_ref()
        .map(|store| store.current_grants_for_report(time::OffsetDateTime::now_utc()))
        .transpose()?
        .unwrap_or_default()
        .into_iter()
        .filter(|entry| !entry.expired)
        .map(|entry| entry.grant)
        .collect::<Vec<_>>();
    let assessment = policy_assessment::operator_materialized(
        &snapshot, &candidate, policy, &source, &grants, None, None,
    )?;
    let data = Retained {
        snapshot,
        candidate,
        materialized: materialized.to_string(),
        assessment,
        project: None,
        project_changes: Vec::new(),
        retiring: false,
    };
    if !dependencies_ready(&data, &data.assessment) {
        return Err(invalid(
            "host setup is invalid or needs an existing trusted dependency; no approval was submitted",
        ));
    }
    retain(
        writer,
        policy,
        run,
        operation_id,
        &data,
        None,
        Some(setup_revision),
    )
}

/// Read the deployment's selected immutable controls and private local bindings.
/// Later policy changes remain current authority; this read performs no restore.
fn selected_project(policy: &Policy, writer: &Writer, name: &str) -> Result<(Record, Retained)> {
    let binding = policy
        .project_bindings()
        .and_then(|bindings| bindings.get(name))
        .and_then(Value::as_str)
        .and_then(|source| serde_json::from_str::<Value>(source).ok())
        .ok_or_else(|| invalid("project binding is unavailable in this deployment"))?;
    let operation = binding["review_operation"]
        .as_str()
        .ok_or_else(|| invalid("project review reference unavailable"))?;
    let record = writer
        .approvals()
        .get(operation)?
        .ok_or_else(|| invalid("adopted project review unavailable"))?;
    if !crate::project::retains_review(policy, &record)
        || record.authority.action["project_revision"] != binding["project_revision"]
    {
        return Err(invalid(
            "project reference differs from its adopted review; inspect current policy",
        ));
    }
    let data = retained(writer, &record)?;
    if data
        .project
        .as_ref()
        .is_none_or(|project| project.deployment.name != name)
        || data.retiring
    {
        return Err(invalid(
            "project reference does not select this local deployment",
        ));
    }
    Ok((record, data))
}

fn project_changes(data: &Retained) -> Result<Vec<safeyolo_project::reconciliation::Change>> {
    if !data.project_changes.is_empty() {
        return Ok(data.project_changes.clone());
    }
    Ok(safeyolo_project::reconciliation::changes(
        &data.snapshot.disclosed_source,
        &data.candidate.source,
    )
    .map_err(invalid)?
    .into_iter()
    .filter(|change| {
        change
            .path
            .first()
            .is_none_or(|key| key != "project_bindings")
    })
    .collect())
}

fn project_consumers(
    policy: &Policy,
    writer: &Writer,
    name: &str,
    source: &str,
    changes: &[safeyolo_project::reconciliation::Change],
) -> Result<(std::collections::BTreeSet<Vec<String>>, Vec<Value>)> {
    let mut shared = std::collections::BTreeSet::new();
    let mut consumers = Vec::new();
    let current = crate::policy::parse_toml_document(source).map_err(unavailable)?;
    for (other, _) in policy
        .project_bindings()
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(|(other, _)| other.as_str() != name)
    {
        let (_, data) = selected_project(policy, writer, other)?;
        let project = data
            .project
            .as_ref()
            .ok_or_else(|| invalid("shared project input unavailable"))?;
        let paths = safeyolo_project::reconciliation::shared_paths(
            changes,
            &project.candidate,
            &project.deployment,
        )
        .map_err(invalid)?;
        let adopted =
            crate::policy::parse_toml_document(&data.materialized).map_err(unavailable)?;
        let stale_agents: Vec<_> = project.deployment.agents.values().filter_map(|actual| {
            let expected = &adopted["agents"][actual]["agent_id"];
            let observed = &current["agents"][actual]["agent_id"];
            (current["agents"].get(actual).is_none() || expected != observed)
                .then(||json!({"name":actual,"adopted_agent_id":expected,"current_agent_id":observed}))
        }).collect();
        if !paths.is_empty() || !stale_agents.is_empty() {
            consumers.push(json!({"deployment":other,"paths":paths,
                "binding_state":if stale_agents.is_empty(){"current"}else{"stale"},"stale_agents":stale_agents}));
            shared.extend(paths);
        }
    }
    Ok((shared, consumers))
}

pub fn show_project(state: &crate::RuntimeState, writer: &Writer, name: &str) -> Result<Value> {
    let policy = active_policy(state)?;
    let (record, data) = selected_project(&policy, writer, name)?;
    let mut view = operator_view(state, writer, &record.approval_id)?;
    let adopted = crate::policy::parse_toml_document(&data.materialized).map_err(unavailable)?;
    let project = data
        .project
        .as_ref()
        .ok_or_else(|| invalid("adopted project input unavailable"))?;
    view["agent_bindings"] = json!(
        project
            .deployment
            .agents
            .iter()
            .map(|(logical, actual)| {
                (
                    logical,
                    json!({"name":actual,"agent_id":adopted["agents"][actual]["agent_id"]}),
                )
            })
            .collect::<std::collections::BTreeMap<_, _>>()
    );
    view["project_name"] = json!(name);
    let changes = project_changes(&data)?;
    view["provenance"] = json!({"review_operation":record.authority.action["snapshot_request_id"],
        "deployment_id":policy.project_bindings().and_then(|bindings|bindings.get(name)).and_then(Value::as_str)
            .and_then(|source|serde_json::from_str::<Value>(source).ok()).map(|binding|binding["deployment_id"].clone()),
        "project_revision":record.authority.action["project_revision"],
        "definition_id":project.candidate.definition_id,"candidate_id":project.candidate.candidate_id,
        "source_manifest":project.source_manifest,
        "definitions":project.candidate.definitions,"fixed_dependencies":project.candidate.dependencies,
        "files":project.candidate.files.iter().map(|(reference,file)|json!({"reference":reference,"sha256":file.sha256,"kind":file.kind,"local":file.local})).collect::<Vec<_>>(),
        "local_selections":project.candidate.selections,"deployment":project.deployment,
        "policy_fields":changes.iter().map(|change|json!({"path":change.path,"ownership":if change.before.is_none(){"created"}else{"modified"}})).collect::<Vec<_>>(),
        "agents":{"ownership":"referenced","bindings":view["agent_bindings"]},
        "services":{"ownership":"referenced","bindings":project.deployment.services},
        "grants":{"ownership":"referenced","owner":"current policy and gateway grants"},
        "rooms":{"owner":"Coord","bindings":project.deployment.rooms},
        "retention":"Retirement preserves referenced agents, services, rooms, credentials, work history and workspace data. Project policy contributions are reviewed separately."});
    let current_source = state
        .read()
        .map_err(unavailable)?
        .config
        .policy_file
        .as_ref()
        .map(std::fs::read_to_string)
        .transpose()
        .map_err(unavailable)?
        .ok_or_else(|| invalid("current policy source unavailable"))?;
    view["binding_drift"] = json!({"state":"observed","paths":safeyolo_project::reconciliation::drift(&current_source,&changes).map_err(invalid)?
        .iter().map(|change|&change.path).collect::<Vec<_>>()});
    view["shared_consumers"] =
        json!(project_consumers(&policy, writer, name, &current_source, &changes)?.1);
    view["control_status"] = json!(if view["assessment"]["project"].is_object() {
        "retained"
    } else {
        "unavailable"
    });
    view["current_authority"] = json!(
        "The selected controls and bindings are retained inputs. Later owner changes remain effective; use policy show for current authority. No restore or runtime activation was performed."
    );
    Ok(view)
}

/// The host operator selects the deployment. Checkout bytes supply only a
/// proposal; the existing human policy decision remains the effect owner.
pub fn prepare_project(
    state: &crate::RuntimeState,
    writer: &Writer,
    input: &crate::project::AdoptionRequest,
) -> Result<Value> {
    if !safeyolo_coord_client::request_ids::valid_request_id(&input.operation_id) {
        return Err(invalid("choose a req- operation_id before project review"));
    }
    if let Some(record) = writer.approvals().get(&input.operation_id)? {
        let data = retained(writer, &record)?;
        if data.project.as_ref().map(|project| project.revision()) != Some(input.project.revision())
            || data.retiring != input.retire
        {
            return Err(invalid(
                "changed project selection needs a new operation_id; read the original request",
            ));
        }
        return operator_view(state, writer, &record.approval_id);
    }
    let runtime = state.read().map_err(unavailable)?.clone();
    let policy = runtime
        .policy
        .as_deref()
        .ok_or_else(|| invalid("policy unavailable"))?;
    if !input.retire {
        crate::project::validate_adoption(&input.project, policy)
            .map_err(|error| invalid(error.to_string()))?;
    }
    let previous = if policy
        .project_bindings()
        .and_then(|bindings| bindings.get(&input.project.deployment.name))
        .is_some()
    {
        Some(selected_project(policy, writer, &input.project.deployment.name)?.1)
    } else {
        None
    };
    if let Some(previous) = &previous {
        let revision = previous
            .project
            .as_ref()
            .ok_or_else(|| invalid("adopted project unavailable"))?
            .revision();
        if input.expected_revision.as_deref() != Some(&revision)
            && (input.expected_revision.is_some()
                || revision != input.project.revision()
                || input.retire)
        {
            return Err(invalid(
                "project binding changed or was not explicitly selected; inspect project show and prepare a review with the current expected_revision",
            ));
        }
    } else if input.expected_revision.is_some() || input.retire {
        return Err(invalid(
            "selected project binding is no longer present; inspect the original operation before another review",
        ));
    }
    let path = runtime
        .config
        .policy_file
        .as_deref()
        .ok_or_else(|| invalid("policy source unavailable"))?;
    let saved = Zeroizing::new(std::fs::read_to_string(path).map_err(unavailable)?);
    let agent = input
        .project
        .deployment
        .agents
        .values()
        .next()
        .ok_or_else(|| invalid("select an existing agent"))?;
    let run = if input.retire {
        // Retirement is an operator policy review, including when a referenced
        // agent was already removed. Its historical requester issues no grant.
        serde_json::from_value(
            previous
                .as_ref()
                .ok_or_else(|| invalid("selected adoption unavailable"))?
                .snapshot
                .metadata["requester"]
                .clone(),
        )
        .map_err(unavailable)?
    } else {
        AgentRun {
            agent: agent.clone(),
            agent_id: policy
                .evidence_agent_id(agent)
                .ok_or_else(|| invalid("selected durable agent identity is unavailable"))?
                .into(),
            run_id: String::new(),
        }
    };
    let snapshot = policy
        .full_snapshot(
            &saved,
            path,
            &policy_snapshot::instance_id(&runtime.config)?,
            &run,
        )
        .map_err(unavailable)?;
    if snapshot.metadata["saved_matches_active"] != true {
        return Err(invalid(
            "saved and active policy differ; reconcile policy show before project review",
        ));
    }
    let owned = previous
        .as_ref()
        .map(project_changes)
        .transpose()?
        .unwrap_or_default();
    let (shared, _) = project_consumers(
        policy,
        writer,
        &input.project.deployment.name,
        &snapshot.disclosed_source,
        &owned,
    )?;
    let (source, contributions) = if input.retire {
        (
            safeyolo_project::reconciliation::withdraw(&snapshot.disclosed_source, &owned, &shared)
                .map_err(invalid)?,
            Vec::new(),
        )
    } else {
        safeyolo_project::reconciliation::update(
            &snapshot.disclosed_source,
            &owned,
            &shared,
            &input.project.candidate,
            &input.project.deployment,
        )
        .map_err(invalid)?
    };
    let mut affected = owned.clone();
    affected.extend(
        safeyolo_project::reconciliation::changes(&snapshot.disclosed_source, &source)
            .map_err(invalid)?,
    );
    let (_, consumers) = project_consumers(
        policy,
        writer,
        &input.project.deployment.name,
        &snapshot.disclosed_source,
        &affected,
    )?;
    crate::host_agents::check_project(&source).map_err(|error| invalid(error.to_string()))?;
    for selection in input
        .project
        .candidate
        .selections
        .values()
        .filter(|selection| {
            !input.retire && selection.requirement.kind == safeyolo_project::RequirementKind::Mount
        })
    {
        let requirement = &selection.requirement;
        let host = selection
            .value
            .as_ref()
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("selected mount path unavailable"))?;
        let destination = requirement
            .destination
            .as_deref()
            .ok_or_else(|| invalid("selected guest mount destination unavailable"))?;
        let spec = format!(
            "{host}:{destination}{}",
            if requirement.read_only { ":ro" } else { "" }
        );
        if crate::host_boot::mount_destination(&spec).map_err(|error| invalid(error.to_string()))?
            != destination
        {
            return Err(invalid(
                "selected mount differs from its fixed guest destination",
            ));
        }
    }
    let source = if input.retire {
        let mut document = source
            .parse::<toml_edit::DocumentMut>()
            .map_err(unavailable)?;
        document
            .get_mut("project_bindings")
            .and_then(toml_edit::Item::as_table_like_mut)
            .ok_or_else(|| invalid("project bindings unavailable"))?
            .remove(&input.project.deployment.name);
        document.to_string()
    } else {
        crate::project::retain_binding(&source, input).map_err(unavailable)?
    };
    let candidate = Candidate {
        snapshot_request_id: input.operation_id.clone(),
        source,
        definition_version: crate::definition_version().into(),
    };
    let materialized = snapshot
        .materialize(&candidate.source)
        .map_err(unavailable)?
        .to_string();
    let grants = runtime
        .gateway_grants
        .as_ref()
        .map(|store| store.current_grants_for_report(time::OffsetDateTime::now_utc()))
        .transpose()?
        .unwrap_or_default()
        .into_iter()
        .map(|entry| entry.grant)
        .collect::<Vec<_>>();
    let service_changes = if input.retire {
        Vec::new()
    } else {
        crate::project::service_changes(&input.project, policy).map_err(unavailable)?
    };
    let grants = current_grants(policy, &grants);
    if !service_changes.is_empty() {
        let proposed =
            crate::project::proposed_services(&input.project, policy).map_err(unavailable)?;
        let mut assessment = policy_assessment::operator_materialized(
            &snapshot,
            &candidate,
            policy,
            &saved,
            &grants,
            Some(&materialized),
            Some(proposed),
        )?;
        assessment["project"] = json!(input.project);
        assessment["deployment"] =
            crate::project::deployment_view(&runtime.config).map_err(unavailable)?;
        assessment["service_changes"] = json!(service_changes);
        assessment["current_state"]["assessment_inputs"] = json!(
            "Current adopted lists, grants and before definitions; proposed after service definitions are candidate data and have not been adopted."
        );
        policy_assessment::attach_decision_record(&mut assessment);
        return Ok(
            json!({"status":"dependency_adoption_required","operation_id":input.operation_id,"assessment":assessment,
            "approval_created":false,"policy_changed":false,"activated":false,
            "next_action":"Review service_changes and shared consumers. Use services check, the existing operator service directory and services show to adopt and verify those exact definitions; then prepare a fresh project review. No dependent policy was activated. Independently adopted dependencies remain with their owners if later policy adoption fails."}),
        );
    }
    // A repeated review registers its new request ID against the same valid
    // pending candidate. Incidental bookkeeping IDs must not create prompts.
    let pending: Option<String> = writer.approvals().connect()?.query_row(
        "SELECT approval_id FROM approvals WHERE status='pending' AND json_extract(record,'$.authority.action.project_revision')=?1 AND json_extract(record,'$.authority.action.project_action')=?2 ORDER BY rowid DESC LIMIT 1",
        rusqlite::params![input.project.revision(),if input.retire {"retire"}else{"adopt"}], |row|row.get(0)).optional().map_err(unavailable)?;
    if let Some(id) = pending
        && let Some(record) = writer.approvals().get(&id)?
        && let Ok(previous) = retained(writer, &record)
        && base_current(&runtime, &saved, &record)?
        && review(&previous, policy, &saved, &grants, false, &runtime.config)
            .is_ok_and(|current| current["input_identity"] == previous.assessment["input_identity"])
    {
        let requester = serde_json::from_value::<AgentRun>(
            record.authority.action["base"]["requester"].clone(),
        )
        .map_err(unavailable)?;
        let record = retain(
            writer,
            policy,
            &requester,
            &input.operation_id,
            &previous,
            None,
            None,
        )?;
        drop(runtime);
        return operator_view(state, writer, &record.approval_id);
    }
    let mut data = Retained {
        snapshot,
        candidate,
        materialized,
        assessment: Value::Null,
        project: Some(input.project.clone()),
        project_changes: contributions,
        retiring: input.retire,
    };
    data.assessment = review(&data, policy, &saved, &grants, false, &runtime.config)?;
    data.assessment["shared_consumers"] = json!(consumers);
    data.assessment["project_source_changes"] = json!(safeyolo_project::choices::source_changes(
        &input.project.candidate,
        previous
            .as_ref()
            .and_then(|retained| retained.project.as_ref())
            .map(|project| &project.candidate)
    ));
    if input.retire {
        data.assessment["retention"] = json!({"agents":"referenced; retained with running state",
            "services":"referenced; retained","rooms":"Coord-owned; briefs and work history retained",
            "credentials":"retained","workspace_data":"retained","external_effects":"not undone"});
    }
    if !dependencies_ready(&data, &data.assessment) {
        return Err(invalid(
            "project needs its existing trusted list/check/service adoption owner before policy review; no project authority was activated",
        ));
    }
    // Reuse a still-current canonical adoption when the same resolved setup is
    // already active. A changed control definition still needs its own review.
    if !input.retire && data.materialized == saved.as_str() {
        let connection = writer.approvals().connect()?;
        let previous: Option<String> = connection.query_row(
            "SELECT approval_id FROM approvals WHERE status='approved' AND json_extract(record,'$.authority.action.project_revision')=?1 ORDER BY rowid DESC LIMIT 1",
            [input.project.revision()], |row| row.get(0)).optional().map_err(unavailable)?;
        if let Some(id) = previous {
            let mut view = operator_view(state, writer, &id)?;
            if view["result"]["status"] == "active" {
                // Reconcile a lost unchanged-review reply through the new
                // request as well as the original approved record. This adds
                // no approval and does not replay the adopted policy.
                writer
                    .approvals()
                    .connect()?
                    .execute(
                        "INSERT INTO approval_requests VALUES (?1,?2)",
                        rusqlite::params![input.operation_id, id],
                    )
                    .map_err(unavailable)?;
                view["project_status"] = json!("unchanged");
                return Ok(view);
            }
        }
    }
    let record = retain(writer, policy, &run, &input.operation_id, &data, None, None)?;
    drop(runtime);
    writer
        .emit(event(&record, "admin.project_review_prepared"))
        .map_err(unavailable)?;
    operator_view(state, writer, &record.approval_id)
}

fn requester(runtime: &crate::Runtime, record: &Record, run: &AgentRun) -> Result<bool> {
    Ok(record.authority.action["kind"] == "policy_change"
        && record.authority.action["run"] == json!(run)
        && runtime
            .policy
            .as_deref()
            .is_some_and(|policy| run.current(policy))
        && record.authority.action["base"]["instance_id"]
            == policy_snapshot::instance_id(&runtime.config)?)
}

/// Safe on shared approval reads: no current policy, model, source or grant
/// content from the operator's review enters this projection.
pub fn view(writer: &Writer, policy: &Policy, record: &Record) -> Result<Value> {
    let mut view = record.view(policy)?;
    let status = if view["status"] == "pending" {
        json!("available")
    } else {
        view["status"].clone()
    };
    for option in view["options"].as_array_mut().into_iter().flatten() {
        option["status"] = status.clone();
    }
    view["request_history"] = writer.approvals().request_history(record)?;
    view["attention"] = json!(record.attention);
    view["result_delivery"] = record.result_delivery.view();
    view["recovery"] = json!(
        "Read this canonical request after a lost reply. An applying or unresolved result grants no retry. A stale candidate needs a fresh approved snapshot, preparation and human decision."
    );
    Ok(view)
}

pub fn read_agent(
    state: &crate::RuntimeState,
    writer: &Writer,
    run: &AgentRun,
    id: &str,
) -> Result<Option<Value>> {
    let Some(record) = recover(state, writer, id)? else {
        return Ok(None);
    };
    let runtime = state.read().map_err(unavailable)?.clone();
    if !requester(&runtime, &record, run)? {
        return Ok(None);
    }
    view(
        writer,
        runtime
            .policy
            .as_deref()
            .ok_or_else(|| invalid("policy unavailable"))?,
        &record,
    )
    .map(Some)
}

pub(crate) fn operator_view(
    state: &crate::RuntimeState,
    writer: &Writer,
    id: &str,
) -> Result<Value> {
    let record = recover(state, writer, id)?.ok_or_else(|| invalid("policy change unavailable"))?;
    let policy = active_policy(state)?;
    let mut view = view(writer, &policy, &record)?;
    let runtime = state.read().map_err(unavailable)?.clone();
    let path = runtime
        .config
        .policy_file
        .as_deref()
        .ok_or_else(|| invalid("policy unavailable"))?;
    let source = Zeroizing::new(std::fs::read_to_string(path).map_err(unavailable)?);
    let saved = source_revision(&source);
    let active = policy.native_source_text().map(source_revision);
    view["observed_policy_state"] = json!({"saved_source_revision":saved,"active_source_revision":active,
        "saved_matches_active":active.as_deref()==Some(saved.as_str()),
        "recorded_result_is_current":record.result["saved_source_revision"]==saved && record.result["active_source_revision"].as_str()==active.as_deref()});
    match retained(writer, &record) {
        Ok(data) => {
            if record.status == "pending" {
                let grants = runtime
                    .gateway_grants
                    .as_ref()
                    .map(|store| store.current_grants_for_report(time::OffsetDateTime::now_utc()))
                    .transpose()?
                    .unwrap_or_default()
                    .into_iter()
                    .map(|entry| entry.grant)
                    .collect::<Vec<_>>();
                let current = review(
                    &data,
                    &policy,
                    &source,
                    &grants,
                    !record.authority.action["restore_of"].is_null(),
                    &runtime.config,
                );
                let matches = current.is_ok_and(|current| {
                    current["input_identity"] == data.assessment["input_identity"]
                }) && base_current(&runtime, &source, &record)?;
                view["reviewed_inputs_match_current"] = json!(matches);
                if crate::decision_assessment::host::changed_expired_host_grants(
                    &data.assessment,
                    crate::host_execution::now() as i64,
                )
                .is_some()
                {
                    view["status"] = json!("expired");
                    view["approval"]["required"] = json!(false);
                    for option in view["options"].as_array_mut().into_iter().flatten() {
                        option["status"] = json!("expired");
                    }
                } else if !matches {
                    view["status"] = json!("stale");
                    view["approval"]["required"] = json!(false);
                    for option in view["options"].as_array_mut().into_iter().flatten() {
                        option["status"] = json!("stale");
                    }
                }
            }
            view["assessment"] = data.assessment.clone();
            view["assessment"]["summary"] = json!(
                "Trusted read-only assessment retained for this exact submission. The canonical status and result identify the decision and activation outcome. Inspect the complete diff, authority and limitations before deciding."
            );
            view["prior_revision"] = data.snapshot.disclosed();
            view["review_content"] = json!(
                "Host-computed consequences and complete redacted before/after source. Authored comments and rationale are untrusted. Hidden fields are preserved; a restore explicitly reinstates the retained prior content."
            );
        }
        Err(_) => {
            view["review_content"] = json!(
                "Private candidate/prior source unavailable or expired. Canonical outcome metadata remains; no decision can apply missing content."
            )
        }
    }
    if let Ok(record_json) = serde_json::to_value(
        crate::decision_assessment::assess_approval_record(&policy, &view),
    ) {
        view["decision_record"] = record_json;
    }
    Ok(view)
}

/// Recover only an interrupted owner from a previous proxy session. Never
/// reapply. A consistent exact file/live pair is evidence; other states stay
/// explicitly unresolved for the operator's ordinary policy recovery.
fn recover(state: &crate::RuntimeState, writer: &Writer, id: &str) -> Result<Option<Record>> {
    let Some(record) = writer.approvals().get(id)? else {
        return Ok(None);
    };
    if record.authority.action["kind"] != "policy_change" {
        return Ok(None);
    }
    if record.status != "applying"
        || record.result["owner_session"] == writer.approvals().session_id
    {
        return Ok(Some(record));
    }
    let path = state
        .read()
        .map_err(unavailable)?
        .config
        .policy_file
        .clone()
        .ok_or_else(|| invalid("policy unavailable"))?;
    let runtime = state.read().map_err(unavailable)?.clone();
    let source = Zeroizing::new(std::fs::read_to_string(&path).map_err(unavailable)?);
    let saved = source_revision(&source);
    let active = runtime
        .policy
        .as_deref()
        .and_then(Policy::native_source_text)
        .map(source_revision);
    writer.approvals().decide(id, |current| {
        if current.status != "applying" || current.result["owner_session"] == writer.approvals().session_id { return Ok(()); }
        let applied = current.authority.action["materialized_revision"].as_str() == Some(saved.as_str()) && active.as_deref() == Some(saved.as_str());
        let unchanged = current.authority.action["base"]["saved_source_revision"] == saved
            && current.authority.action["base"]["active_source_revision"].as_str() == active.as_deref();
        current.status = if applied { "approved" } else if unchanged { "failed" } else { "unresolved" }.into();
        current.result = json!({"status":if applied{"active"}else if unchanged{"interrupted_before_apply"}else{"unresolved"},
            "saved_source_revision":saved,"active_source_revision":active,"recovered":true,
            "policy_changed":if applied{json!(true)}else if unchanged{json!(false)}else{Value::Null},
            "next_action":if applied||unchanged{Value::Null}else{json!("Inspect saved/active policy with policy show; do not replay. Prepare a new reviewed candidate or use the operator policy repair path.")}});
        Ok(())
    })
}

pub(crate) fn resolve(
    state: &crate::RuntimeState,
    writer: &Writer,
    id: &str,
    decision: super::super::network_action::Decision,
    option: Option<&str>,
    reviewer: Option<(&crate::peer_support::Caller, &str)>,
) -> Result<(u16, Value)> {
    if reviewer.is_some() {
        // DOC: docs/policy-adoption.md
        return Err(invalid(
            "full policy adoption requires the human operator's decision",
        ));
    }
    if option.is_some_and(|option| option != "apply") {
        return Err(invalid("select the exact policy apply option"));
    }
    let original =
        recover(state, writer, id)?.ok_or_else(|| invalid("policy change unavailable"))?;
    if original.status != "pending" {
        return decision_view(state, writer, id);
    }
    let data = retained(writer, &original)?;
    let mut selected = false;
    writer.approvals().decide(id, |record| {
        if record.status != "pending" { return Ok(()); }
        selected = true;
        record.option = Some("apply".into());
        record.status = if matches!(decision, super::super::network_action::Decision::Reject) { "rejected" } else { "applying" }.into();
        record.result = json!({"status":record.status,"decided_by":{"kind":"operator"},"owner_session":writer.approvals().session_id,"policy_changed":false});
        Ok(())
    })?;
    if !selected || matches!(decision, super::super::network_action::Decision::Reject) {
        return decision_view(state, writer, id);
    }
    let stale = std::cell::Cell::new(false);
    let outcome = crate::adopt_native_policy(
        state,
        |saved, runtime, grants| {
            let policy = runtime
                .policy
                .as_deref()
                .ok_or_else(|| invalid("policy unavailable"))?;
            if original.expired()
                || data.candidate.definition_version != crate::definition_version()
                || !base_current(runtime, saved, &original)?
            {
                stale.set(true);
                return Err(invalid(
                    "policy base, requester, retention or installed definitions changed; prepare a fresh candidate and review",
                ));
            }
            let assessment = review(
                &data,
                policy,
                saved,
                grants,
                !original.authority.action["restore_of"].is_null(),
                &runtime.config,
            )
            .inspect_err(|_| {
                stale.set(true);
            })?;
            if !base_current(runtime, saved, &original)?
                || assessment["input_identity"] != data.assessment["input_identity"]
            {
                stale.set(true);
                return Err(invalid(
                    "policy candidate is stale; prepare a fresh candidate and human review",
                ));
            }
            if crate::decision_assessment::host::changed_expired_host_grants(
                &assessment,
                crate::host_execution::now() as i64,
            )
            .is_some()
            {
                stale.set(true);
                return Err(invalid(
                    "host grant expired; target enrollment and vault key remain reusable, but a fresh host grant and policy candidate must be submitted",
                ));
            }
            if !dependencies_ready(&data, &assessment) {
                return Err(invalid(
                    "candidate dependencies require their existing trusted adoption path before submission",
                ));
            }
            // Only already authorized references reach the native loader. Compare
            // the actually loaded list contents too, before any policy save.
            let candidate = policy
                .reload_native_source(
                    &data.materialized,
                    runtime
                        .config
                        .policy_file
                        .as_deref()
                        .ok_or_else(|| invalid("policy unavailable"))?,
                )
                .map_err(|_| {
                    stale.set(true);
                    invalid("materialized validity or adopted inputs changed; prepare a fresh candidate and review")
                })?;
            if !data.snapshot.adoption_inputs_match(&candidate)
                || candidate
                    .named_checks()
                    .adopted_feed_revisions()
                    .as_object()
                    .into_iter()
                    .flatten()
                    .any(|(name, revision)| {
                        data.assessment["input_identity"]["check_feeds"][name] != *revision
                    })
            {
                stale.set(true);
                return Err(invalid(
                    "adopted input changed; prepare a fresh candidate and review",
                ));
            }
            if !base_current(runtime, saved, &original)? {
                stale.set(true);
                return Err(invalid(
                    "requester or policy base changed during preparation",
                ));
            }
            Ok((data.materialized.clone(), candidate))
        },
        || {
            writer.approvals().decide(id, |record| {
            if record.status != "applying" || record.authority_digest != original.authority_digest { return Err(invalid("policy decision changed during adoption")); }
            record.status = "approved".into();
            record.result = json!({"status":"active","policy_changed":true,"decided_by":{"kind":"operator"},
                "candidate_revision":record.authority.action["candidate_revision"],
                "saved_source_revision":record.authority.action["materialized_revision"],"active_source_revision":record.authority.action["materialized_revision"],
                "saved_matches_active":true,"activation_required":false});
            Ok(())
        })?.ok_or_else(|| invalid("canonical policy receipt unavailable"))?;
            Ok(())
        },
    );
    if let Err(error) = outcome {
        writer.approvals().decide(id, |record| {
            if matches!(record.status.as_str(), "applying" | "approved") {
                record.status = if stale.get() { "stale" } else if error.kind == super::super::ErrorKind::Rollback { "unresolved" } else { "failed" }.into();
                record.result = json!({"status":record.status,"policy_changed":if error.kind==super::super::ErrorKind::Rollback{Value::Null}else{json!(false)},
                    "error":error.to_string(),"decided_by":{"kind":"operator"},
                    "next_action":"Inspect policy show and this canonical receipt. Stale/failed candidates need fresh preparation and review. An unresolved recovery requires operator policy repair; never replay the decision."});
            }
            Ok(())
        })?;
    }
    decision_view(state, writer, id)
}

fn decision_view(state: &crate::RuntimeState, writer: &Writer, id: &str) -> Result<(u16, Value)> {
    let mut view = operator_view(state, writer, id)?;
    let decided = writer
        .approvals()
        .get(id)?
        .ok_or_else(|| invalid("canonical decision unavailable"))?;
    if writer
        .emit(event(&decided, "admin.policy_change_decided"))
        .is_err()
    {
        view["audit_status"] =
            json!("unavailable; the canonical decision and outcome are retained");
    }
    Ok((200, view))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Restore {
    pub operation_id: String,
    pub approval_id: String,
}

/// A restore is another exact candidate and human decision against the current
/// base, never a write of an old file over an intervening edit.
pub fn restore(state: &crate::RuntimeState, writer: &Writer, input: &Restore) -> Result<Value> {
    if !safeyolo_coord_client::request_ids::valid_request_id(&input.operation_id) {
        return Err(invalid(
            "choose a req- operation_id before preparing restore",
        ));
    }
    if let Some(record) = writer.approvals().get(&input.operation_id)? {
        if record.authority.action["restore_of"] != input.approval_id {
            return Err(invalid("changed restore requires a new operation_id"));
        }
        return operator_view(state, writer, &record.approval_id);
    }
    let original = writer
        .approvals()
        .get(&input.approval_id)?
        .ok_or_else(|| invalid("prior revision unavailable"))?;
    let prior = retained(writer, &original)?;
    let path = state
        .read()
        .map_err(unavailable)?
        .config
        .policy_file
        .clone()
        .ok_or_else(|| invalid("policy unavailable"))?;
    let runtime = state.read().map_err(unavailable)?.clone();
    let policy = runtime
        .policy
        .as_deref()
        .ok_or_else(|| invalid("policy unavailable"))?;
    let saved = Zeroizing::new(std::fs::read_to_string(&path).map_err(unavailable)?);
    let run: AgentRun =
        serde_json::from_value(original.authority.action["base"]["requester"].clone())
            .map_err(unavailable)?;
    let snapshot = policy
        .full_snapshot(
            &saved,
            &path,
            &policy_snapshot::instance_id(&runtime.config)?,
            &run,
        )
        .map_err(|_| invalid("current policy snapshot unavailable"))?;
    let source = prior
        .snapshot
        .materialize(&prior.snapshot.disclosed_source)
        .map_err(|_| invalid("prior policy restoration unavailable"))?;
    let candidate = Candidate {
        snapshot_request_id: input.approval_id.clone(),
        source: source.to_string(),
        definition_version: crate::definition_version().into(),
    };
    let grants = runtime
        .gateway_grants
        .as_ref()
        .map(|store| store.current_grants_for_report(time::OffsetDateTime::now_utc()))
        .transpose()?
        .unwrap_or_default()
        .into_iter()
        .map(|entry| entry.grant)
        .collect::<Vec<_>>();
    let mut data = Retained {
        snapshot,
        candidate,
        materialized: source.to_string(),
        assessment: Value::Null,
        project: None,
        project_changes: Vec::new(),
        retiring: false,
    };
    data.assessment = review(&data, policy, &saved, &grants, true, &runtime.config)?;
    let record = retain(
        writer,
        policy,
        &run,
        &input.operation_id,
        &data,
        Some(&input.approval_id),
        None,
    )?;
    drop(runtime);
    writer
        .emit(event(&record, "admin.policy_restore_prepared"))
        .map_err(unavailable)?;
    operator_view(state, writer, &record.approval_id)
}

pub fn event(record: &Record, name: &'static str) -> Event {
    let requested = name == "agent.policy_change_submitted";
    let mut event = Event::new(
        name,
        if requested {
            crate::audit::Kind::Agent
        } else {
            crate::audit::Kind::Admin
        },
        crate::audit::Severity::High,
        "Exact local policy change requires a human decision",
    );
    event.agent = record.authority.action["agent"].as_str().map(str::to_owned);
    event.request_id = Some(record.request_id.clone());
    event.attribution = Some(crate::audit::Attribution {
        evidence_owner: event.agent.clone(),
        trusted_transport_identity: if requested { event.agent.clone() } else { None },
        initiator: Some(if requested {
            crate::audit::Initiator::Agent
        } else {
            crate::audit::Initiator::Operator
        }),
        status: Some(crate::audit::AttributionStatus::Resolved),
        provenance: None,
    });
    event.approval = Some(crate::audit::Approval {
        required: record.status == "pending",
        approval_type: crate::audit::ApprovalType::PolicyChange,
        key: record.approval_id.clone(),
        target: record.authority.action["base"]["instance_id"]
            .as_str()
            .unwrap_or("")
            .into(),
        scope_hint: json!({"candidate_revision":record.authority.action["candidate_revision"]})
            .into(),
    });
    event.details =
        json!({"approval_id":record.approval_id,"authority_digest":record.authority_digest,
        "candidate_revision":record.authority.action["candidate_revision"],"outcome":record.status})
        .into();
    event
}
