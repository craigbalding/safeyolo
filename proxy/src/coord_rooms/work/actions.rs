//! Participant actions derived from canonical work, with immutable delivery receipts.
//! Receiving an action never claims work, changes a verdict or accepts an output.
use super::*;

pub use safeyolo_coord_client::work_action::Action;

fn push(
    actions: &mut Vec<Action>,
    work: &Work,
    actor: Actor<'_>,
    kind: &str,
    basis: Value,
    required: bool,
) {
    let key = safeyolo_coord_timeline::action_key(
        &json!(work.room_id),
        &json!(work.work_id),
        &json!(actor.principal()),
        kind,
        basis,
    );
    actions.push(Action {
        key,
        kind: kind.into(),
        work_id: work.work_id.clone(),
        work_version: work.version,
        claim_generation: work.claim_generation,
        target_generation: work.target_generation,
        requires_action: required,
    });
}

pub(crate) fn for_work(
    conn: &Connection,
    work: &Work,
    actor: Actor<'_>,
) -> Result<Vec<Action>, WorkError> {
    for_work_with_status(work, actor, &acceptance::status(conn, work)?)
}

pub fn for_work_with_status(
    work: &Work,
    actor: Actor<'_>,
    status: &Value,
) -> Result<Vec<Action>, WorkError> {
    let mut actions = Vec::new();
    let participant = actor.principal();
    // A claim is part of the same assignment delivery, not a second model job.
    let unfinished = ["open", "claimed"].contains(&work.state.as_str());
    if unfinished
        && let Some(assignment) = safeyolo_coord_timeline::assignment(&serde_json::to_value(work)?)
        && assignment["participant"] == json!(participant)
    {
        actions.push(Action {
            key: assignment["key"].as_str().unwrap().into(),
            kind: assignment["kind"].as_str().unwrap().into(),
            work_id: work.work_id.clone(),
            work_version: work.version,
            claim_generation: work.claim_generation,
            target_generation: work.target_generation,
            requires_action: true,
        });
    }
    if let Some(check) = &work.check {
        if check.requester == participant
            && let Some(answer) = &check.answer
        {
            push(
                &mut actions,
                work,
                actor,
                "check_answered",
                json!(answer.work_version),
                false,
            );
        }
    } else if let Some(challenge) = &work.challenge {
        if challenge.disposition.is_none()
            && challenge.deciders.contains(&participant)
            && (challenge.response.is_some() || work.state == "cancelled")
        {
            push(
                &mut actions,
                work,
                actor,
                "resolve_challenge",
                json!({"response":challenge.response.as_ref().map(|r|r.work_version),"deciders":challenge.deciders,"generation":work.claim_generation}),
                true,
            );
        }
        if challenge.author == participant {
            if let Some(response) = &challenge.response {
                push(
                    &mut actions,
                    work,
                    actor,
                    "challenge_answered",
                    json!(response.work_version),
                    false,
                );
            }
            if let Some(disposition) = &challenge.disposition {
                push(
                    &mut actions,
                    work,
                    actor,
                    "challenge_resolved",
                    json!(disposition.work_version),
                    false,
                );
            }
        }
    } else {
        if work.created_by == json!(participant) {
            if let Some(output) = &work.output {
                push(
                    &mut actions,
                    work,
                    actor,
                    "output_published",
                    json!(output.work_version),
                    false,
                );
            }
            if ["done", "cancelled"].contains(&work.state.as_str()) {
                push(
                    &mut actions,
                    work,
                    actor,
                    "execution_finished",
                    json!({"state":work.state,"generation":work.claim_generation}),
                    false,
                );
            }
        }
    }
    if let Some(requirements) = &work.acceptance_requirements {
        let satisfied = status["obligations"]
            .as_array()
            .is_some_and(|o| o.iter().all(|o| o["status"] == "satisfied"));
        let decided = status["decisions"].as_array().is_some_and(|d| {
            d.iter()
                .any(|d| d["author"] == json!(participant) && d["current"] == true)
        });
        let eligible = requirements.deciders.contains(&participant)
            && !(requirements.independent
                && work
                    .output
                    .as_ref()
                    .is_some_and(|o| o.producer == json!(participant)));
        if work.output.as_ref().is_some_and(|output| {
            output.context == context::binding(work)
                && matches!(
                    output.execution_outcome,
                    outputs::ExecutionOutcome::Succeeded
                )
        }) && eligible
            && satisfied
            && !decided
            && status.get("recorded_state").is_none()
        {
            push(
                &mut actions,
                work,
                actor,
                "decide_acceptance",
                json!({"output":work.target_generation,"context":context::binding(work),"requirements":requirements.version,"obligations":status["obligations"]}),
                true,
            );
        }
        if work.output.is_some()
            && (work.created_by == json!(participant)
                || requirements.authorities.contains(&participant)
                || eligible && status["state"] == "conflicting")
        {
            push(
                &mut actions,
                work,
                actor,
                "acceptance_changed",
                status.clone(),
                false,
            );
        }
    }
    Ok(actions)
}

#[cfg(any(test, feature = "runtime-tests"))]
pub fn for_source(
    conn: &Connection,
    room: &str,
    actor: Actor<'_>,
    id: &str,
) -> Result<Vec<Action>, WorkError> {
    for_source_with_policy(conn, room, actor, id, None)
}

pub(super) fn for_source_with_policy(
    conn: &Connection,
    room: &str,
    actor: Actor<'_>,
    id: &str,
    policy: Option<&crate::policy::Policy>,
) -> Result<Vec<Action>, WorkError> {
    let work = current(conn, room, id)?;
    let root = work
        .check
        .as_ref()
        .map(|c| &c.subject.root_work_id)
        .or_else(|| work.challenge.as_ref().map(|c| &c.subject.root_work_id));
    let mut actions = for_work_with_status(
        &work,
        actor,
        &acceptance::status_with_policy(conn, &work, policy)?,
    )?;
    if let Some(root) = root
        && root != id
    {
        let root = current(conn, room, root)?;
        actions.extend(for_work_with_status(
            &root,
            actor,
            &acceptance::status_with_policy(conn, &root, policy)?,
        )?);
    }
    Ok(actions)
}

#[cfg(any(test, feature = "runtime-tests"))]
pub fn read(
    conn: &mut Connection,
    room: &str,
    actor: Actor<'_>,
    id: &str,
    include_received: bool,
) -> Result<Value, WorkError> {
    read_with_policy(conn, room, actor, id, include_received, None)
}

pub fn read_with_policy(
    conn: &mut Connection,
    room: &str,
    actor: Actor<'_>,
    id: &str,
    include_received: bool,
    policy: Option<&crate::policy::Policy>,
) -> Result<Value, WorkError> {
    let tx = conn.transaction()?;
    let room_id = authorize_with_policy(&tx, room, actor, false, policy)?;
    let mut items = Vec::new();
    for action in for_source_with_policy(&tx, &room_id, actor, id, policy)? {
        let received: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM coord_operations WHERE principal_kind=?1 AND principal_id=?2 AND operation_type='coord.work.receive_action' AND operation_id=?3)", params![actor.kind(),actor.id(),action.key], |r|r.get(0))?;
        if include_received || !received {
            items.push(action);
        }
    }
    Ok(json!({"room_id":room_id,"source_work_id":id,"actions":items}))
}
