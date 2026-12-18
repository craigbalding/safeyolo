//! Room-authorized timeline and optional current participant-read observation.
use super::*;

pub(crate) fn read(
    conn: &mut Connection,
    room: &str,
    actor: Actor<'_>,
    id: &str,
    options: safeyolo_coord_timeline::PageOptions<'_>,
    policy: Option<&crate::policy::Policy>,
) -> Result<Value, WorkError> {
    let stale = options.stale;
    let tx = conn.transaction()?;
    let room_id = authorize_with_policy(&tx, room, actor, false, policy)?;
    let root = current(&tx, &room_id, id)?;
    let (pending, truncated) = pending_actions(&tx, &room_id, room, id, policy, stale)?;
    let mut result =
        safeyolo_coord_timeline::page(&tx, &room_id, room, id, options, now(), &pending)
            .map_err(|error| WorkError(error.0, error.1))?;
    let mut described = serde_json::to_value(&root)?;
    described["acceptance_status"] = acceptance::status_with_policy(&tx, &root, policy)?;
    if stale {
        described = offline(described);
    }
    let status = &described["acceptance_status"];
    let mut summary = json!({"state":status["state"],"reason":status["reason"],
        "target_generation":status["target_generation"],"requirements_version":status["requirements_version"]});
    if let Some(recorded) = status.get("recorded_state") {
        summary["recorded_state"] = recorded.clone();
    }
    result["current"]["acceptance_status"] = summary;
    result["related_work_truncated"] = json!(truncated);
    result["current"]["assignment"] = json!(root.assignee);
    Ok(result)
}

/// Operator list rows need the current state and waits, without the event page,
/// supervisor invocations or private publication metadata of a detail read.
pub(crate) fn list_summary(
    conn: &mut Connection,
    room: &str,
    id: &str,
    policy: Option<&crate::policy::Policy>,
) -> Result<Value, WorkError> {
    let tx = conn.transaction()?;
    let room_id = authorize(&tx, room, Actor::Operator, false)?;
    let root = current(&tx, &room_id, id)?;
    let (pending, _) = pending_actions(&tx, &room_id, room, id, policy, false)?;
    let observed = now();
    let waits = safeyolo_coord_timeline::waits(&tx, &room_id, &pending, observed)?;
    Ok(json!({"current":{"version":root.version,"state":root.state,
        "claim_generation":root.claim_generation,"target_generation":root.target_generation},
        "status":"partial","observed_at":observed,"pending":waits,
        "source":{"recorder":"coord","clock":"unix_ms","precision_ms":1,"freshness":"current"}}))
}

fn pending_actions(
    conn: &Connection,
    room_id: &str,
    room: &str,
    id: &str,
    policy: Option<&crate::policy::Policy>,
    stale: bool,
) -> Result<(Vec<Value>, bool), WorkError> {
    let mut pending = Vec::new();
    let mut query = conn.prepare(&format!("SELECT document_json FROM coord_work WHERE work_id IN ({}) ORDER BY work_id=?2 DESC,work_id LIMIT 201", safeyolo_coord_timeline::WORK_SCOPE))?;
    let rows = query.query_map(params![room_id, id], |r| r.get::<_, String>(0))?;
    let mut count = 0;
    'works: for row in rows {
        count += 1;
        if count > 200 {
            break;
        }
        let work: Work = serde_json::from_str(&row?)?;
        let mut described = serde_json::to_value(&work)?;
        described["acceptance_status"] = acceptance::status_with_policy(conn, &work, policy)?;
        if stale {
            described = offline(described);
        }
        let mut participants = Vec::new();
        if let Some(assignment) = safeyolo_coord_timeline::assignment(&serde_json::to_value(&work)?)
        {
            participants.push(serde_json::from_value::<subjects::Principal>(
                assignment["participant"].clone(),
            )?);
        }
        if let Some(check) = &work.challenge {
            participants.extend(check.deciders.iter().cloned());
        }
        if let Some(requirements) = &work.acceptance_requirements {
            participants.extend(requirements.deciders.iter().cloned());
        }
        participants.sort_by(|a, b| (&a.kind, &a.id).cmp(&(&b.kind, &b.id)));
        participants.dedup();
        for participant in participants {
            let actor = match participant.kind.as_str() {
                "operator" => Actor::Operator,
                "agent" => Actor::Agent(&participant.id),
                _ => continue,
            };
            for action in
                actions::for_work_with_status(&work, actor, &described["acceptance_status"])?
                    .into_iter()
                    .filter(|a| a.requires_action)
            {
                let mut value = serde_json::to_value(action)?;
                value["participant"] = json!(participant);
                if let Some((at, source)) = decision_ready_at(conn, &work, &value)? {
                    value["ready_at"] = json!(at);
                    value["ready_at_source"] = json!(source);
                }
                value["room_access"] =
                    match authorize_with_policy(conn, room, actor, false, policy) {
                        Ok(_) => "current",
                        Err(WorkError(403 | 404, _)) => "unavailable",
                        Err(_) => "unknown",
                    }
                    .into();
                if let Some(assignment) =
                    safeyolo_coord_timeline::assignment(&serde_json::to_value(&work)?)
                    && assignment["key"] == value["key"]
                {
                    value["attempt_generation"] = assignment["claim_generation"].clone();
                }
                pending.push(value);
                if pending.len() > 20 {
                    break 'works;
                }
            }
        }
    }
    let truncated = count > 200 || pending.len() > 20;
    Ok((pending, truncated))
}

/// Eligibility and action identity come from `actions::for_work`. These are
/// timestamps for its exact current basis, not new authority or execution proof.
fn decision_ready_at(
    conn: &Connection,
    work: &Work,
    action: &Value,
) -> Result<Option<(i64, &'static str)>, WorkError> {
    match action["kind"].as_str() {
        Some("decide_acceptance") if work.automatic.is_empty() => {
            let Some(requirements) = &work.acceptance_requirements else {
                return Ok(None);
            };
            let Some(output) = &work.output else {
                return Ok(None);
            };
            let mut at = output.published_at.max(requirements.selected_at);
            for required in requirements.checks.iter().chain(&requirements.challenges) {
                let review = current(conn, &work.room_id, &required.work_id)?;
                let boundary = review
                    .check
                    .as_ref()
                    .and_then(|c| c.answer.as_ref().map(|a| a.answered_at))
                    .or_else(|| {
                        review
                            .challenge
                            .as_ref()
                            .and_then(|c| c.disposition.as_ref().map(|d| d.resolved_at))
                    });
                let Some(boundary) = boundary else {
                    return Ok(None);
                };
                at = at.max(boundary);
            }
            Ok(Some((
                at,
                "current output, selected requirements and satisfied review boundaries",
            )))
        }
        Some("resolve_challenge") => {
            let Some(challenge) = &work.challenge else {
                return Ok(None);
            };
            let at = conn.query_row(
                "SELECT created_at FROM coord_work_revisions WHERE room_id=?1 AND work_id=?2
                AND json_extract(document_json,'$.claim_generation')=?3
                AND json_extract(document_json,'$.challenge.deciders')=json(?4)
                AND json_extract(document_json,'$.challenge.response.work_version') IS ?5
                AND json_extract(document_json,'$.challenge.disposition') IS NULL
                AND (json_extract(document_json,'$.challenge.response') IS NOT NULL
                     OR json_extract(document_json,'$.state')='cancelled') ORDER BY version LIMIT 1",
                params![work.room_id,work.work_id,work.claim_generation,
                    serde_json::to_string(&challenge.deciders)?,
                    challenge.response.as_ref().map(|r| r.work_version)],
                |r| r.get::<_, i64>(0),
            ).optional()?;
            Ok(at.map(|at| {
                (
                    at,
                    "first retained revision of the current challenge decision basis",
                )
            }))
        }
        _ => Ok(None),
    }
}

/// Called only after a successful direct current Agent API read. Internal
/// preflight, historical, status, action and operator reads never call this.
pub(crate) fn observe_read(
    conn: &mut Connection,
    room: &str,
    actor: Actor<'_>,
    id: &str,
    read_version: i64,
    acceptance_status: &Value,
) -> Result<(), WorkError> {
    observe_read_with_policy(conn, room, actor, id, read_version, acceptance_status, None)
}

pub(crate) fn observe_read_with_policy(
    conn: &mut Connection,
    room: &str,
    actor: Actor<'_>,
    id: &str,
    read_version: i64,
    acceptance_status: &Value,
    policy: Option<&crate::policy::Policy>,
) -> Result<(), WorkError> {
    if matches!(actor, Actor::Operator | Actor::Machine(_)) {
        return Ok(());
    }
    let tx = conn.transaction()?;
    let room_id = authorize_with_policy(&tx, room, actor, false, policy)?;
    let work = current(&tx, &room_id, id)?;
    if work.version != read_version {
        return Err(conflict(
            "Work changed before participant access could be retained",
        ));
    }
    for action in actions::for_work_with_status(&work, actor, acceptance_status)?
        .into_iter()
        .filter(|a| a.requires_action)
    {
        safeyolo_coord_timeline::record_access(
            &tx,
            &room_id,
            &serde_json::to_value(&work)?,
            &json!(actor.principal()),
            &serde_json::to_value(action)?,
            now(),
        )?;
    }
    tx.commit()?;
    Ok(())
}
