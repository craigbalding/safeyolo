//! Durable work ownership. Authorization, replay, versions and delivery commit together.
use super::{hash, now};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub(crate) mod acceptance;
pub(crate) mod actions;
pub(crate) mod assessment;
pub(crate) mod attestations;
pub(crate) mod automatic;
pub(crate) mod challenges;
pub(crate) mod checks;
pub(crate) mod context;
pub(crate) mod continuation;
mod factory_policy;
pub(crate) mod github;
pub(crate) mod outputs;
pub(crate) mod reviews;
pub(crate) mod subjects;
pub(crate) mod timeline;

// Reuse the Coord message content bound for a complete work mutation.
pub(crate) const MAX_REQUEST_BYTES: usize = 256 * 1024;
pub(crate) const MAX_PAGE: usize = 200;

#[derive(Debug)]
pub(crate) struct WorkError(pub u16, pub String);
impl std::fmt::Display for WorkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.1)
    }
}
impl std::error::Error for WorkError {}
impl From<rusqlite::Error> for WorkError {
    fn from(error: rusqlite::Error) -> Self {
        Self(503, format!("work store unavailable: {error}"))
    }
}
impl From<serde_json::Error> for WorkError {
    fn from(error: serde_json::Error) -> Self {
        Self(500, format!("invalid stored work: {error}"))
    }
}
fn invalid(detail: &str) -> WorkError {
    WorkError(400, detail.into())
}
fn conflict(detail: &str) -> WorkError {
    WorkError(409, detail.into())
}

#[derive(Clone, Copy)]
pub(crate) enum Actor<'a> {
    Operator,
    Machine(&'a str),
    Agent(&'a str),
    Remote(&'a super::federation::RemoteAgent),
}
impl<'a> Actor<'a> {
    pub(super) fn principal(self) -> subjects::Principal {
        subjects::Principal {
            kind: self.kind().into(),
            id: self.id().into(),
        }
    }
    pub(super) fn kind(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::Machine(_) => "machine",
            Self::Agent(_) | Self::Remote(_) => "agent",
        }
    }
    pub(super) fn id(self) -> &'a str {
        match self {
            Self::Operator => "operator",
            Self::Machine(id) => id,
            Self::Agent(id) => id,
            Self::Remote(remote) => &remote.principal_id,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Mutation {
    Create {
        title: String,
        external_ref: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        assignee: Option<subjects::Principal>,
        #[serde(skip_serializing_if = "Option::is_none")]
        factory: Option<crate::factory::work::Reference>,
        #[serde(skip_serializing_if = "Option::is_none")]
        task_context: Option<context::Input>,
    },
    ReceiveAction {
        work_id: String,
        action_key: String,
    },
    Claim {
        work_id: String,
        expected_version: i64,
        expected_generation: i64,
    },
    Release {
        work_id: String,
        expected_version: i64,
        expected_generation: i64,
    },
    Complete {
        work_id: String,
        expected_version: i64,
        expected_generation: i64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_context_generation: Option<i64>,
        short_result: Option<String>,
    },
    SelectContext {
        work_id: String,
        expected_version: i64,
        expected_generation: i64,
        expected_context_generation: i64,
        #[serde(deserialize_with = "context::required_input")]
        context: Option<context::Input>,
        reason: String,
    },
    Continue {
        work_id: String,
        expected_version: i64,
        expected_generation: i64,
        reason: String,
        evidence_refs: Vec<String>,
    },
    Reassign {
        work_id: String,
        expected_version: i64,
        expected_generation: i64,
        agent_id: String,
    },
    PublishOutput {
        work_id: String,
        expected_version: i64,
        expected_generation: i64,
        expected_target_generation: i64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_context_generation: Option<i64>,
        target_ref: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        artifact_base64: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        assessment: Option<context::Input>,
        execution_outcome: outputs::ExecutionOutcome,
        summary: String,
        #[serde(default)]
        evidence_refs: Vec<String>,
    },
    ResolveAction {
        work_id: String,
        expected_version: i64,
        expected_generation: i64,
        obligation_id: String,
        outcome: automatic::State,
        summary: String,
        #[serde(default)]
        evidence_refs: Vec<String>,
    },
    ResolvePrerequisite {
        invocation_id: String,
        expected_version: i64,
        outcome: automatic::State,
        summary: String,
        evidence_refs: Vec<String>,
    },
    RetryPrerequisite {
        invocation_id: String,
        expected_version: i64,
        summary: String,
        evidence_refs: Vec<String>,
    },
    Cancel {
        work_id: String,
        expected_version: i64,
        expected_generation: i64,
        reason: String,
    },
    Attest {
        work_id: String,
        target_generation: i64,
        kind: String,
        verdict: attestations::Verdict,
        summary: String,
        #[serde(default)]
        evidence_refs: Vec<String>,
    },
    RequestCheck {
        subject: subjects::SubjectRef,
        criterion: String,
        reviewer: subjects::Principal,
        #[serde(default)]
        independent: bool,
        external_ref: Option<String>,
    },
    AnswerCheck {
        work_id: String,
        expected_version: i64,
        expected_generation: i64,
        verdict: attestations::Verdict,
        summary: String,
        #[serde(default)]
        evidence_refs: Vec<String>,
    },
    RaiseChallenge {
        subject: subjects::SubjectRef,
        assertion: String,
        grounds: String,
        #[serde(default)]
        evidence_refs: Vec<String>,
        responder: subjects::Principal,
        deciders: Vec<subjects::Principal>,
        #[serde(default)]
        independent: bool,
        external_ref: Option<String>,
    },
    RespondChallenge {
        work_id: String,
        expected_version: i64,
        expected_generation: i64,
        summary: String,
        #[serde(default)]
        evidence_refs: Vec<String>,
        correction: Option<subjects::SubjectRef>,
    },
    ResolveChallenge {
        work_id: String,
        expected_version: i64,
        expected_generation: i64,
        expected_response_version: i64,
        decision: challenges::Decision,
        reason: String,
        #[serde(default)]
        evidence_refs: Vec<String>,
    },
    RecoverChallengeDeciders {
        work_id: String,
        expected_version: i64,
        expected_generation: i64,
        deciders: Vec<subjects::Principal>,
        reason: String,
    },
    SetRequirements {
        work_id: String,
        expected_version: i64,
        expected_generation: i64,
        expected_requirements_version: i64,
        authorities: Vec<subjects::Principal>,
        deciders: Vec<subjects::Principal>,
        #[serde(default)]
        independent: bool,
        #[serde(default)]
        checks: Vec<acceptance::ReviewReference>,
        #[serde(default)]
        challenges: Vec<acceptance::ReviewReference>,
        reason: String,
    },
    SelectReview {
        work_id: String,
        expected_version: i64,
        expected_generation: i64,
        expected_requirements_version: i64,
        review_kind: acceptance::ReviewKind,
        review: acceptance::ReviewReference,
        replace_work_id: Option<String>,
        reason: String,
    },
    DecideAcceptance {
        work_id: String,
        expected_version: i64,
        expected_generation: i64,
        expected_requirements_version: i64,
        expected_target_generation: i64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_context_generation: Option<i64>,
        verdict: attestations::Verdict,
        summary: String,
        #[serde(default)]
        evidence_refs: Vec<String>,
    },
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Work {
    pub work_id: String,
    pub room_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub operator_task: bool,
    pub external_ref: Option<String>,
    #[serde(default)]
    pub context_generation: i64,
    #[serde(default)]
    pub selected_context: Option<context::Selection>,
    #[serde(default)]
    pub assignee: Option<subjects::Principal>,
    #[serde(default)]
    pub factory: Option<crate::factory::work::Selection>,
    pub target_ref: Option<String>,
    pub target_generation: i64,
    // Retained work without a publication has no inferred producer or outcome.
    #[serde(default)]
    pub output: Option<outputs::Publication>,
    #[serde(default)]
    pub cancellation: Option<Value>,
    #[serde(default)]
    pub check: Option<checks::Check>,
    #[serde(default)]
    pub challenge: Option<challenges::Challenge>,
    #[serde(default)]
    pub acceptance_requirements: Option<acceptance::Requirements>,
    #[serde(default)]
    pub acceptance_decisions: Vec<acceptance::AcceptanceDecision>,
    #[serde(default)]
    pub continuation: Option<continuation::Continuation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub automatic: Vec<automatic::Obligation>,
    pub state: String,
    pub claim_agent_id: Option<String>,
    pub claim_generation: i64,
    pub claimed_at: Option<i64>,
    pub claim_expires_at: Option<i64>,
    pub created_by: Value,
    pub short_result: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub version: i64,
}

pub(crate) fn authorize(
    conn: &Connection,
    room: &str,
    actor: Actor<'_>,
    write: bool,
) -> Result<String, WorkError> {
    authorize_with_policy(conn, room, actor, write, None)
}

pub(crate) fn authorize_with_policy(
    conn: &Connection,
    room: &str,
    actor: Actor<'_>,
    write: bool,
    policy: Option<&crate::policy::Policy>,
) -> Result<String, WorkError> {
    let room_id: String = conn
        .query_row("SELECT room_id FROM rooms WHERE name=?1", [room], |r| {
            r.get(0)
        })
        .optional()?
        .ok_or_else(|| WorkError(404, "room not found or not accessible".into()))?;
    if let Actor::Remote(remote) = actor {
        super::federation::authorize(conn, remote)
            .map_err(|_| WorkError(403, "federation access changed".into()))?;
    }
    if !matches!(actor, Actor::Operator) {
        member_with_policy(conn, &room_id, actor.id(), write, policy)?;
    }
    Ok(room_id)
}

pub(super) fn members(
    conn: &Connection,
    room: &str,
    policy: Option<&crate::policy::Policy>,
) -> Result<Vec<super::membership::EffectiveMember>, WorkError> {
    match policy {
        Some(policy) => super::membership::effective_with_policy(conn, room, policy),
        None => super::membership::effective(conn, room),
    }
    .map_err(|e| WorkError(503, e.to_string()))
}

fn member_with_policy(
    conn: &Connection,
    room_id: &str,
    agent: &str,
    write: bool,
    policy: Option<&crate::policy::Policy>,
) -> Result<(), WorkError> {
    let permissions = members(conn, room_id, policy)?
        .into_iter()
        .find(|m| m.participant.principal_kind == "agent" && m.participant.principal_id == agent)
        .map(|m| m.participant.permissions)
        .ok_or_else(|| WorkError(404, "room not found or not accessible".into()))?;
    let permits = |p| permissions.iter().any(|v| v == p);
    if !permits("receive") || (write && !permits("send")) {
        return Err(WorkError(
            403,
            "work reads require receive; mutations require send and receive".into(),
        ));
    }
    Ok(())
}

pub(crate) fn read(
    conn: &mut Connection,
    room: &str,
    actor: Actor<'_>,
    work_id: &str,
) -> Result<Value, WorkError> {
    let tx = conn.transaction()?;
    let room_id = authorize(&tx, room, actor, false)?;
    describe(&tx, current(&tx, &room_id, work_id)?)
}

pub(crate) fn read_with_policy(
    conn: &mut Connection,
    room: &str,
    actor: Actor<'_>,
    work_id: &str,
    policy: Option<&crate::policy::Policy>,
) -> Result<Value, WorkError> {
    let tx = conn.transaction()?;
    let room_id = authorize_with_policy(&tx, room, actor, false, policy)?;
    describe_with_policy(&tx, current(&tx, &room_id, work_id)?, policy)
}

pub(crate) fn read_at_version(
    conn: &mut Connection,
    room: &str,
    actor: Actor<'_>,
    work_id: &str,
    version: i64,
) -> Result<Value, WorkError> {
    read_at_version_with_policy(conn, room, actor, work_id, version, None)
}

pub(crate) fn read_at_version_with_policy(
    conn: &mut Connection,
    room: &str,
    actor: Actor<'_>,
    work_id: &str,
    version: i64,
    policy: Option<&crate::policy::Policy>,
) -> Result<Value, WorkError> {
    let tx = conn.transaction()?;
    let room_id = authorize_with_policy(&tx, room, actor, false, policy)?;
    current(&tx, &room_id, work_id)?;
    if version < 1 {
        return Err(invalid("work version must be positive"));
    }
    let document: Option<String> = tx.query_row(
        "SELECT document_json FROM coord_work_revisions WHERE room_id=?1 AND work_id=?2 AND version=?3",
        params![room_id,work_id,version], |r|r.get(0)).optional()?;
    let mut value: Value = serde_json::from_str(
        &document.ok_or_else(|| WorkError(404, "work revision not found".into()))?,
    )?;
    context::describe(&serde_json::from_value(value.clone())?, &mut value)?;
    Ok(value)
}

pub(crate) fn list(
    conn: &mut Connection,
    room: &str,
    actor: Actor<'_>,
    after: &str,
    limit: usize,
    state: Option<&str>,
) -> Result<Value, WorkError> {
    list_with_policy(conn, room, actor, after, limit, state, None)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn list_with_policy(
    conn: &mut Connection,
    room: &str,
    actor: Actor<'_>,
    after: &str,
    limit: usize,
    state: Option<&str>,
    policy: Option<&crate::policy::Policy>,
) -> Result<Value, WorkError> {
    let tx = conn.transaction()?;
    let room_id = authorize_with_policy(&tx, room, actor, false, policy)?;
    if !(1..=MAX_PAGE).contains(&limit)
        || state.is_some_and(|s| !["open", "claimed", "done", "cancelled"].contains(&s))
    {
        return Err(invalid(
            "limit must be 1..200; state must be open, claimed, done or cancelled",
        ));
    }
    let state_filter = if state.is_some() {
        "state=?3"
    } else {
        "?3 IS NULL"
    };
    let mut rows = tx.prepare(&format!(
        "SELECT document_json FROM coord_work WHERE room_id=?1 AND work_id>?2 AND {state_filter}
         ORDER BY work_id LIMIT ?4"
    ))?;
    let mut rows = rows.query(params![room_id, after, state, limit as i64 + 1])?;
    let mut items = Vec::new();
    let mut more = false;
    while let Some(row) = rows.next()? {
        if items.len() == limit {
            more = true;
            break;
        }
        let work = serde_json::from_str::<Work>(&row.get::<_, String>(0)?)?;
        items.push(describe_with_policy(&tx, work, policy)?);
    }
    let next = more.then(|| items.last().unwrap()["work_id"].clone());
    Ok(json!({"room_id":room_id,"items":items,"next_after":next}))
}

pub(super) fn current(conn: &Connection, room_id: &str, work_id: &str) -> Result<Work, WorkError> {
    let document: String = conn
        .query_row(
            "SELECT document_json FROM coord_work WHERE room_id=?1 AND work_id=?2",
            params![room_id, work_id],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| WorkError(404, "work not found or not accessible".into()))?;
    Ok(serde_json::from_str(&document)?)
}

pub(crate) fn describe(conn: &Connection, work: Work) -> Result<Value, WorkError> {
    describe_with_policy(conn, work, None)
}

pub(crate) fn describe_with_policy(
    conn: &Connection,
    work: Work,
    policy: Option<&crate::policy::Policy>,
) -> Result<Value, WorkError> {
    let acceptance_status = acceptance::status_with_policy(conn, &work, policy)?;
    let status = if let Some(check) = &work.check {
        Some(
            json!({"kind":"check", "subject_current":subjects::is_current(conn, &work.room_id, &check.subject)?,
            "state":if check.answer.is_some() && work.state == "done" {"answered"} else {"pending"}}),
        )
    } else if let Some(challenge) = &work.challenge {
        Some(
            json!({"kind":"challenge", "subject_current":subjects::is_current(conn, &work.room_id, &challenge.subject)?,
            "state":if challenge.disposition.is_some() {"resolved"} else {"unresolved"}}),
        )
    } else {
        None
    };
    let mut value = serde_json::to_value(&work)?;
    context::describe(&work, &mut value)?;
    value["acceptance_status"] = acceptance_status;
    if let Some(status) = status {
        value["review_status"] = status;
    }
    Ok(value)
}

fn new_work(
    room_id: &str,
    actor: Actor<'_>,
    title: String,
    external_ref: Option<String>,
    at: i64,
) -> Work {
    Work {
        work_id: format!("work-{}", uuid::Uuid::new_v4().simple()),
        room_id: room_id.into(),
        title,
        operator_task: false,
        external_ref,
        context_generation: 0,
        selected_context: None,
        assignee: None,
        factory: None,
        target_ref: None,
        target_generation: 0,
        output: None,
        cancellation: None,
        check: None,
        challenge: None,
        acceptance_requirements: None,
        acceptance_decisions: Vec::new(),
        continuation: None,
        automatic: vec![],
        state: "open".into(),
        claim_agent_id: None,
        claim_generation: 0,
        claimed_at: None,
        claim_expires_at: None,
        created_by: json!({"kind":actor.kind(),"id":actor.id()}),
        short_result: None,
        created_at: at,
        updated_at: at,
        version: 1,
    }
}

pub(crate) fn revision(
    conn: &Connection,
    room_id: &str,
    work_id: &str,
    version: i64,
) -> Result<Value, WorkError> {
    let document: String = conn.query_row("SELECT document_json FROM coord_work_revisions WHERE room_id=?1 AND work_id=?2 AND version=?3", params![room_id,work_id,version], |r| r.get(0))?;
    Ok(serde_json::from_str(&document)?)
}

struct MutationRequest {
    room_id: String,
    input: Value,
    operation: String,
    operation_type: String,
    request_hash: String,
    replay: Option<Value>,
}

fn validate_request(
    conn: &Connection,
    room: &str,
    actor: Actor<'_>,
    mutation: &Mutation,
    operation: Option<&str>,
    policy: Option<&crate::policy::Policy>,
) -> Result<MutationRequest, WorkError> {
    let room_id = authorize_with_policy(conn, room, actor, true, policy)?;
    if matches!(
        mutation,
        Mutation::Continue { .. }
            | Mutation::SelectContext { .. }
            | Mutation::Create {
                task_context: Some(_),
                ..
            }
    ) && operation.is_none()
    {
        return Err(invalid(
            "task creation, continuation, and context selection require a caller-selected operation ID",
        ));
    }
    let generated = match mutation {
        Mutation::ReceiveAction { action_key, .. } => action_key.clone(),
        _ => uuid::Uuid::new_v4().simple().to_string(),
    };
    // Delivery uses its canonical action key, independent of a caller retry ID.
    let operation = match mutation {
        Mutation::ReceiveAction { .. } => generated.as_str(),
        _ => operation.unwrap_or(&generated),
    };
    if operation.trim().is_empty() {
        return Err(invalid("operation ID must be nonempty"));
    }
    let input = serde_json::to_value(mutation)?;
    if input.to_string().len().saturating_add(operation.len()) > MAX_REQUEST_BYTES {
        return Err(invalid("work mutation exceeds 262144 UTF-8 bytes"));
    }
    let action = input["action"].as_str().unwrap();
    let operation_type = format!("coord.work.{action}");
    let request_hash = hash(
        json!({"room_id":room_id,"mutation":input})
            .to_string()
            .as_bytes(),
    );
    // A prerequisite may retain an external effect before a Work receipt exists.
    // Check that request before selecting bindings, even if this input selects none.
    let retained: Option<String> = conn.query_row(
        "SELECT request_hash FROM coord_operations WHERE principal_kind=?1 AND principal_id=?2 AND operation_type=?3 AND operation_id=?4",
        params![actor.kind(),actor.id(),format!("{operation_type}.prerequisite"),operation], |r| r.get(0),
    ).optional()?;
    if retained.is_some_and(|original| original != request_hash) {
        return Err(conflict(
            "operation ID conflicts with the original canonical request",
        ));
    }
    let prior: Option<(String,String)> = conn.query_row(
        "SELECT request_hash,outcome_json FROM coord_operations WHERE principal_kind=?1 AND principal_id=?2 AND operation_type=?3 AND operation_id=?4",
        params![actor.kind(),actor.id(),operation_type,operation], |r| Ok((r.get(0)?,r.get(1)?)),
    ).optional()?;
    let replay = if let Some((original, result)) = prior {
        if original != request_hash {
            return Err(conflict(
                "operation ID conflicts with the original canonical request",
            ));
        }
        Some(serde_json::from_str(&result)?)
    } else {
        None
    };
    Ok(MutationRequest {
        room_id,
        input,
        operation: operation.into(),
        operation_type,
        request_hash,
        replay,
    })
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Validation {
    Preflight,
    Commit,
}

pub(super) enum Preflight {
    Replay(Value),
    Ready(Option<Box<Work>>),
}

/// Validate a proposed change against one read snapshot without recording it.
pub(super) fn preflight(
    factory_files: Option<(&std::path::Path, &std::path::Path)>,
    configured: &automatic::Configuration,
    conn: &mut Connection,
    room: &str,
    actor: Actor<'_>,
    mutation: Mutation,
    operation: Option<&str>,
) -> Result<Preflight, WorkError> {
    let tx = conn.transaction()?;
    let MutationRequest {
        room_id,
        input,
        replay,
        ..
    } = validate_request(
        &tx,
        room,
        actor,
        &mutation,
        operation,
        configured.policy.as_deref(),
    )?;
    if let Some(result) = replay {
        return Ok(Preflight::Replay(result));
    }
    if automatic::prerequisite::prepare_recovery(configured, &tx, room, actor, &mutation)?.is_some()
    {
        return Ok(Preflight::Ready(None));
    }
    let work = automatic::current_work(&tx, &room_id, &input)?;
    let guard = automatic::guard(
        configured,
        &tx,
        room,
        &room_id,
        &input,
        None,
        Validation::Preflight,
    )?;
    if let Mutation::ReceiveAction {
        work_id,
        action_key,
    } = &mutation
    {
        current_delivery_action(
            &tx,
            &room_id,
            actor,
            work_id,
            action_key,
            configured.policy.as_deref(),
        )?;
    } else {
        prepare_change(
            factory_files,
            configured,
            &tx,
            room,
            &room_id,
            actor,
            mutation,
            &guard,
            Validation::Preflight,
        )?;
    }
    Ok(Preflight::Ready(work.map(Box::new)))
}

fn current_delivery_action(
    conn: &Connection,
    room_id: &str,
    actor: Actor<'_>,
    work_id: &str,
    action_key: &str,
    policy: Option<&crate::policy::Policy>,
) -> Result<actions::Action, WorkError> {
    actions::for_source_with_policy(conn, room_id, actor, work_id, policy)?
        .into_iter()
        .find(|a| a.key == action_key)
        .ok_or_else(|| conflict("work action is no longer current for this participant"))
}

pub(crate) fn mutate(
    factory_files: Option<(&std::path::Path, &std::path::Path)>,
    conn: &mut Connection,
    room: &str,
    actor: Actor<'_>,
    mutation: Mutation,
    operation: Option<&str>,
) -> Result<Value, WorkError> {
    mutate_prepared(factory_files, conn, room, actor, mutation, operation, None)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn mutate_prepared(
    factory_files: Option<(&std::path::Path, &std::path::Path)>,
    conn: &mut Connection,
    room: &str,
    actor: Actor<'_>,
    mutation: Mutation,
    operation: Option<&str>,
    prepared: Option<&automatic::Prepared>,
) -> Result<Value, WorkError> {
    let configured = automatic::configuration(factory_files, prepared)?;
    // A burst of independent claimers serializes at SQLite's writer. Keep the
    // wait within the client's 60-second request deadline for the 100-caller case.
    conn.busy_timeout(std::time::Duration::from_secs(30))?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let MutationRequest {
        room_id,
        input,
        operation,
        operation_type,
        request_hash,
        replay,
    } = validate_request(
        &tx,
        room,
        actor,
        &mutation,
        operation,
        configured.policy.as_deref(),
    )?;
    if let Some(result) = replay {
        return Ok(result);
    }
    let operation = operation.as_str();
    let action = input["action"].as_str().unwrap();
    if let Some(mut invocation) =
        automatic::prerequisite::prepare_recovery(&configured, &tx, room, actor, &mutation)?
    {
        let mut result = automatic::prerequisite::retain_recovery(&tx, &mut invocation)?;
        result["operation_id"] = json!(operation);
        tx.execute("INSERT INTO coord_operations(principal_kind,principal_id,operation_type,operation_id,request_hash,outcome_kind,outcome_json,created_at) VALUES(?1,?2,?3,?4,?5,'success',?6,?7)", params![actor.kind(),actor.id(),operation_type,operation,request_hash,result.to_string(),now()])?;
        let _authority = prepared.map(automatic::Prepared::current).transpose()?;
        tx.commit()?;
        return Ok(result);
    }
    let automatic = automatic::guard(
        &configured,
        &tx,
        room,
        &room_id,
        &input,
        prepared,
        Validation::Commit,
    )?;
    let changed_at = now();
    if let Mutation::ReceiveAction {
        work_id,
        action_key,
    } = &mutation
    {
        let action = current_delivery_action(
            &tx,
            &room_id,
            actor,
            work_id,
            action_key,
            configured.policy.as_deref(),
        )?;
        let result = json!({"action":action,"operation_id":operation});
        tx.execute("INSERT INTO coord_operations(principal_kind,principal_id,operation_type,operation_id,request_hash,outcome_kind,outcome_json,created_at) VALUES(?1,?2,?3,?4,?5,'success',?6,?7)", params![actor.kind(),actor.id(),operation_type,operation,request_hash,result.to_string(),changed_at])?;
        tx.commit()?;
        return Ok(result);
    }
    let (mut work, attestation) = prepare_change(
        factory_files,
        &configured,
        &tx,
        room,
        &room_id,
        actor,
        mutation,
        &automatic,
        Validation::Commit,
    )?;
    let changed_at = work.updated_at;
    if action == "publish_output" {
        factory_policy::publication(
            &tx,
            &mut work,
            actor,
            operation,
            changed_at,
            configured.policy.as_deref(),
        )?;
        // Bind obligations after Factory selects the new output's review requirements.
        automatic::retain(&configured, room, &mut work, &automatic, action, changed_at)?;
    }
    let result = record_change(
        &tx,
        &work,
        actor,
        operation,
        action,
        attestation,
        configured.policy.as_deref(),
    )?;
    tx.execute("INSERT INTO coord_operations(principal_kind,principal_id,operation_type,operation_id,request_hash,outcome_kind,outcome_json,created_at) VALUES(?1,?2,?3,?4,?5,'success',?6,?7)", params![actor.kind(),actor.id(),operation_type,operation,request_hash,result.to_string(),changed_at])?;
    // Only the commit holds the runtime read guard. No evidence acquisition or
    // job execution occurs under this guard or the Coord transaction.
    let _authority = prepared.map(automatic::Prepared::current).transpose()?;
    tx.commit()?;
    Ok(result)
}

/// Apply the authoritative actor, input and state rules to an in-memory change.
/// Both preflight and the committing transaction use this function.
#[allow(clippy::too_many_arguments)]
fn prepare_change(
    factory_files: Option<(&std::path::Path, &std::path::Path)>,
    configured: &automatic::Configuration,
    conn: &Connection,
    room: &str,
    room_id: &str,
    actor: Actor<'_>,
    mutation: Mutation,
    automatic: &automatic::Guard,
    validation: Validation,
) -> Result<(Work, Option<Value>), WorkError> {
    let input = serde_json::to_value(&mutation)?;
    let action = input["action"].as_str().unwrap();
    let changed_at = now();
    let mut attestation = None;
    let mut work = match mutation {
        Mutation::Create {
            title,
            external_ref,
            assignee,
            factory,
            task_context,
        } => {
            if title.trim().is_empty() {
                return Err(invalid("work title must be nonempty"));
            }
            if let Some(assignee) = &assignee {
                if assignee.kind != "agent" {
                    return Err(invalid("execution assignment requires a durable agent ID"));
                }
                assignee.validate(conn, room_id, configured.policy.as_deref())?;
            }
            let mut work = new_work(room_id, actor, title, external_ref, changed_at);
            work.assignee = assignee;
            if let Some(context) = task_context {
                if !matches!(actor, Actor::Operator) {
                    return Err(WorkError(403, "only the operator may create a task".into()));
                }
                if work.assignee.is_none() || automatic.factory.is_some() || factory.is_some() {
                    return Err(invalid(
                        "an operator task requires a member and no factory reference",
                    ));
                }
                work.operator_task = true;
                let policy = configured.policy.as_deref();
                context::select(
                    conn,
                    &mut work,
                    actor,
                    0,
                    Some(context),
                    "Select the operator task details".into(),
                    changed_at,
                    policy,
                )?;
                acceptance::set_requirements(
                    conn,
                    &mut work,
                    actor,
                    0,
                    vec![actor.principal()],
                    vec![actor.principal()],
                    true,
                    vec![],
                    vec![],
                    "The operator decides on published output".into(),
                    changed_at,
                    policy,
                )?;
            }
            if let Some(reference) = automatic.factory.clone().or(factory) {
                factory_policy::select(
                    factory_files,
                    configured.policy.as_deref(),
                    conn,
                    room,
                    actor,
                    &mut work,
                    reference,
                    changed_at,
                )?;
            }
            work
        }
        Mutation::RequestCheck {
            subject,
            criterion,
            reviewer,
            independent,
            external_ref,
        } => checks::request(
            conn,
            room_id,
            actor,
            subject,
            criterion,
            reviewer,
            independent,
            external_ref,
            changed_at,
            configured.policy.as_deref(),
        )?,
        Mutation::RaiseChallenge {
            subject,
            assertion,
            grounds,
            evidence_refs,
            responder,
            deciders,
            independent,
            external_ref,
        } => challenges::raise(
            conn,
            room_id,
            actor,
            subject,
            assertion,
            grounds,
            evidence_refs,
            responder,
            deciders,
            independent,
            external_ref,
            changed_at,
            configured.policy.as_deref(),
        )?,
        mutation => {
            let id = input["work_id"].as_str().unwrap();
            let mut work = current(conn, room_id, id)?;
            automatic::apply(&mut work, automatic);
            if work.factory.is_none()
                && let Some(reference) = automatic.factory.clone()
            {
                let creator = work.created_by["id"].as_str().unwrap_or("").to_owned();
                let selector = if work.created_by["kind"] == "operator" {
                    Actor::Operator
                } else {
                    Actor::Agent(&creator)
                };
                factory_policy::select(
                    factory_files,
                    configured.policy.as_deref(),
                    conn,
                    room,
                    selector,
                    &mut work,
                    reference,
                    changed_at,
                )?;
            }
            // Independent append-only attestations contend only on the candidate,
            // not on another author's submission or on ownership changes.
            if !matches!(mutation, Mutation::Attest { .. }) {
                let version = input["expected_version"].as_i64().unwrap();
                let generation = input["expected_generation"].as_i64().unwrap();
                if version < 1 || generation < 0 {
                    return Err(invalid(
                        "expected version must be positive and expected generation nonnegative",
                    ));
                }
                if work.version != version || generation != work.claim_generation {
                    return Err(conflict(
                        "stale work version or generation; read current work before changing it",
                    ));
                }
            }
            match mutation {
                Mutation::SelectContext {
                    expected_context_generation,
                    context,
                    reason,
                    ..
                } => {
                    context::select(
                        conn,
                        &mut work,
                        actor,
                        expected_context_generation,
                        context,
                        reason,
                        changed_at,
                        configured.policy.as_deref(),
                    )?;
                }
                Mutation::ResolveAction {
                    obligation_id,
                    outcome,
                    summary,
                    evidence_refs,
                    ..
                } => {
                    automatic::resolve(
                        configured,
                        room,
                        &mut work,
                        actor,
                        &obligation_id,
                        outcome,
                        summary,
                        evidence_refs,
                        changed_at,
                    )?;
                }
                Mutation::Continue {
                    reason,
                    evidence_refs,
                    ..
                } => continuation::select(
                    conn,
                    &mut work,
                    actor,
                    reason,
                    evidence_refs,
                    changed_at,
                    configured.policy.as_deref(),
                )?,
                Mutation::SetRequirements {
                    expected_requirements_version,
                    authorities,
                    deciders,
                    independent,
                    checks,
                    challenges,
                    reason,
                    ..
                } => acceptance::set_requirements(
                    conn,
                    &mut work,
                    actor,
                    expected_requirements_version,
                    authorities,
                    deciders,
                    independent,
                    checks,
                    challenges,
                    reason,
                    changed_at,
                    configured.policy.as_deref(),
                )?,
                Mutation::SelectReview {
                    expected_requirements_version,
                    review_kind,
                    review,
                    replace_work_id,
                    reason,
                    ..
                } => acceptance::select_review(
                    conn,
                    &mut work,
                    actor,
                    expected_requirements_version,
                    review_kind,
                    review,
                    replace_work_id,
                    reason,
                    changed_at,
                )?,
                Mutation::DecideAcceptance {
                    expected_requirements_version,
                    expected_target_generation,
                    expected_context_generation,
                    verdict,
                    summary,
                    evidence_refs,
                    ..
                } => {
                    context::expect(&work, expected_context_generation)?;
                    acceptance::decide(
                        conn,
                        &mut work,
                        actor,
                        expected_requirements_version,
                        expected_target_generation,
                        verdict,
                        summary,
                        evidence_refs,
                        changed_at,
                        validation,
                        configured.policy.as_deref(),
                    )?;
                }
                Mutation::AnswerCheck {
                    verdict,
                    summary,
                    evidence_refs,
                    ..
                } => {
                    checks::answer(
                        &mut work,
                        actor,
                        verdict,
                        summary,
                        evidence_refs,
                        changed_at,
                    )?;
                }
                Mutation::RespondChallenge {
                    summary,
                    evidence_refs,
                    correction,
                    ..
                } => {
                    challenges::respond(
                        conn,
                        &mut work,
                        actor,
                        summary,
                        evidence_refs,
                        correction,
                        changed_at,
                    )?;
                }
                Mutation::ResolveChallenge {
                    expected_response_version,
                    decision,
                    reason,
                    evidence_refs,
                    ..
                } => {
                    challenges::resolve(
                        &mut work,
                        actor,
                        expected_response_version,
                        decision,
                        reason,
                        evidence_refs,
                        changed_at,
                    )?;
                }
                Mutation::RecoverChallengeDeciders {
                    deciders, reason, ..
                } => {
                    challenges::recover_deciders(
                        conn,
                        &mut work,
                        actor,
                        deciders,
                        reason,
                        configured.policy.as_deref(),
                    )?;
                }
                Mutation::PublishOutput {
                    expected_target_generation,
                    expected_context_generation,
                    target_ref,
                    artifact_base64,
                    mut assessment,
                    execution_outcome,
                    summary,
                    evidence_refs,
                    ..
                } => {
                    context::expect(&work, expected_context_generation)?;
                    if let Some(input) = &mut assessment {
                        super::records::resolve_context(
                            conn,
                            actor,
                            input,
                            configured.policy.as_deref(),
                        )?;
                        assessment::validate_input(input)?;
                    }
                    outputs::publish(
                        &mut work,
                        actor,
                        expected_target_generation,
                        target_ref,
                        artifact_base64,
                        execution_outcome,
                        summary,
                        evidence_refs,
                        changed_at,
                    )?;
                    work.output.as_mut().unwrap().assessment = assessment;
                    let evaluation = assessment::evaluate(
                        conn,
                        &work,
                        actor,
                        changed_at,
                        configured.policy.as_deref(),
                    )?;
                    // Retain a small publication-time observation. Exact inputs
                    // are already retained; the current read supplies detail.
                    work.output.as_mut().unwrap().evaluation = evaluation.map(|v|json!({
                        "schema":v["schema"],"accounted":v["accounted"],"eligible":v["eligible"],
                        "applicability":v["applicability"],"source_update_coverage":v["source_update_coverage"],
                        "evaluated_at":v["evaluated_at"],"finding_codes":v["findings"].as_array().into_iter().flatten().map(|f|f["code"].clone()).collect::<Vec<_>>(),
                        "findings_truncated":v["findings_truncated"]}));
                    subjects::record_bound(work.output.as_ref().unwrap())?;
                }
                Mutation::Cancel { reason, .. } => {
                    if !["open", "claimed"].contains(&work.state.as_str()) {
                        return Err(conflict("only unfinished work may be cancelled"));
                    }
                    let author = json!({"kind":actor.kind(),"id":actor.id()});
                    let owns = work.state == "claimed"
                        && work.claim_agent_id.as_deref() == Some(actor.id());
                    if !(matches!(actor, Actor::Operator)
                        || owns
                        || work.state == "open" && work.created_by == author)
                    {
                        return Err(WorkError(
                            403,
                            "only the holder, open-work creator or operator may cancel work".into(),
                        ));
                    }
                    if reason.trim().is_empty() || reason.len() > 1024 {
                        return Err(invalid(
                            "cancellation reason must contain 1..1024 UTF-8 bytes",
                        ));
                    }
                    work.state = "cancelled".into();
                    work.claim_generation = work
                        .claim_generation
                        .checked_add(1)
                        .ok_or_else(|| conflict("claim generation cannot advance"))?;
                    work.claim_agent_id = None;
                    work.claimed_at = None;
                    work.cancellation =
                        Some(json!({"author":author,"reason":reason,"cancelled_at":changed_at}));
                }
                Mutation::Attest {
                    target_generation,
                    kind,
                    verdict,
                    summary,
                    evidence_refs,
                    ..
                } => {
                    if target_generation < 1 {
                        return Err(invalid("target_generation must be positive"));
                    }
                    if work.target_ref.is_none() || work.target_generation != target_generation {
                        return Err(conflict(
                            "stale or unset work target; read current work before attesting",
                        ));
                    }
                    if kind.trim().is_empty()
                        || kind.len() > 128
                        || summary.trim().is_empty()
                        || summary.len() > 1024
                        || evidence_refs.len() > 16
                        || evidence_refs.iter().any(|r| r.len() > 1024)
                    {
                        return Err(invalid(
                            "attestation kind must contain 1..128 UTF-8 bytes; summary 1..1024; evidence_refs at most 16 strings of 1024 bytes each",
                        ));
                    }
                    let record = json!({"attestation_id":format!("att-{}",uuid::Uuid::new_v4().simple()),"room_id":room_id,"work_id":work.work_id,
                    "work_version":work.version.checked_add(1).ok_or_else(||conflict("work version cannot advance"))?,
                    "target_generation":target_generation,"target_ref":work.target_ref,"kind":kind,"verdict":verdict,
                    "author":{"kind":actor.kind(),"id":actor.id()},"summary":summary,"evidence_refs":evidence_refs,"created_at":changed_at});
                    if record.to_string().len() > attestations::MAX_RECORD_BYTES {
                        return Err(invalid("attestation exceeds 32768 serialized UTF-8 bytes"));
                    }
                    attestation = Some(record);
                }
                Mutation::Claim { .. } | Mutation::Reassign { .. } => {
                    if matches!(mutation, Mutation::Claim { .. })
                        && crate::host_lifecycle::scheduled::work_deferred(
                            conn,
                            actor.id(),
                            room_id,
                        )
                        .map_err(|error| WorkError(503, error.to_string()))?
                    {
                        return Err(conflict(
                            "worker scope is closed for shutdown; retained Work can resume on the next activation",
                        ));
                    }
                    let agent_id = match &mutation {
                        Mutation::Reassign { agent_id, .. } if matches!(actor, Actor::Operator) => {
                            agent_id.as_str()
                        }
                        Mutation::Reassign { .. } => {
                            return Err(WorkError(
                                403,
                                "only the operator may reassign work".into(),
                            ));
                        }
                        _ => match actor {
                            Actor::Agent(id) => id,
                            Actor::Remote(remote) => &remote.principal_id,
                            Actor::Operator | Actor::Machine(_) => {
                                return Err(invalid(
                                    "operator claims use reassign with a durable agent ID",
                                ));
                            }
                        },
                    };
                    if action == "claim" && work.state != "open" {
                        return Err(conflict("work is not open for claim"));
                    }
                    member_with_policy(
                        conn,
                        room_id,
                        agent_id,
                        true,
                        configured.policy.as_deref(),
                    )?;
                    if action == "claim"
                        && work
                            .assignee
                            .as_ref()
                            .is_some_and(|p| p.kind != "agent" || p.id != agent_id)
                    {
                        return Err(WorkError(
                            403,
                            "only the assigned participant may claim work".into(),
                        ));
                    }
                    if action == "reassign" && work.check.is_none() && work.challenge.is_none() {
                        work.assignee = Some(subjects::Principal {
                            kind: "agent".into(),
                            id: agent_id.into(),
                        });
                    }
                    checks::assign(&mut work, agent_id, action == "reassign")?;
                    challenges::assign(&mut work, agent_id, action == "reassign")?;
                    work.state = "claimed".into();
                    work.claim_agent_id = Some(agent_id.into());
                    work.claim_generation = work
                        .claim_generation
                        .checked_add(1)
                        .ok_or_else(|| conflict("claim generation cannot advance"))?;
                    work.claimed_at = Some(changed_at);
                    work.cancellation = None;
                    if action == "reassign" {
                        work.continuation = None;
                    }
                }
                Mutation::Release { .. } | Mutation::Complete { .. } => {
                    if work.state != "claimed" {
                        return Err(conflict("work has no active claim"));
                    }
                    if !matches!(actor, Actor::Operator)
                        && work.claim_agent_id.as_deref() != Some(actor.id())
                    {
                        return Err(WorkError(
                            403,
                            "only the holder or operator may release or complete work".into(),
                        ));
                    }
                    work.state = if action == "release" { "open" } else { "done" }.into();
                    if let Mutation::Complete {
                        short_result,
                        expected_context_generation,
                        ..
                    } = mutation
                    {
                        context::expect(&work, expected_context_generation)?;
                        if work.check.is_some() || work.challenge.is_some() {
                            return Err(conflict(
                                "use answer_check or respond_challenge to complete assigned review work",
                            ));
                        }
                        work.short_result = short_result;
                    }
                    if action == "release" {
                        work.claim_agent_id = None;
                        work.claimed_at = None;
                    }
                }
                Mutation::Create { .. }
                | Mutation::ResolvePrerequisite { .. }
                | Mutation::RetryPrerequisite { .. }
                | Mutation::ReceiveAction { .. }
                | Mutation::RequestCheck { .. }
                | Mutation::RaiseChallenge { .. } => unreachable!(),
            }
            work.version = work
                .version
                .checked_add(1)
                .ok_or_else(|| conflict("work version cannot advance"))?;
            work
        }
    };
    work.updated_at = changed_at;
    if action != "publish_output" {
        automatic::retain(configured, room, &mut work, automatic, action, changed_at)?;
    }
    Ok((work, attestation))
}

fn record_change(
    conn: &Connection,
    work: &Work,
    actor: Actor<'_>,
    operation: &str,
    action: &str,
    attestation: Option<Value>,
    policy: Option<&crate::policy::Policy>,
) -> Result<Value, WorkError> {
    let room_id = &work.room_id;
    let changed_at = work.updated_at;
    let operation_type = format!("coord.work.{action}");
    let publication = format!(
        "coord-work://{}/{}@{}",
        work.room_id, work.work_id, work.version
    );
    let selected_context = matches!(action, "create" | "select_context");
    let selected_profile = work
        .selected_context
        .as_ref()
        .and_then(|s| s.profile.as_ref());
    let assessment = work.output.as_ref().and_then(|o| o.assessment.as_ref());
    if let Some(record) = if selected_context {
        selected_profile
    } else if action == "publish_output" {
        assessment
    } else {
        None
    } {
        super::records::record_publication(
            conn,
            actor,
            &record.reference.owner,
            &record.reference.set,
            &publication,
            policy,
        )?;
    }
    if selected_context
        && let Some(record) = work
            .selected_context
            .as_ref()
            .and_then(|s| s.record.as_ref())
    {
        super::records::record_publication(
            conn,
            actor,
            &record.reference.owner,
            &record.reference.set,
            &publication,
            policy,
        )?;
    }
    if action == "publish_output"
        && let Some(target) = work
            .target_ref
            .as_deref()
            .and_then(|s| s.strip_prefix("coord-record-set://"))
    {
        let (owner, set) = target.split_once('/').ok_or_else(|| {
            invalid("record-set output requires coord-record-set://OWNER/sha256:DIGEST")
        })?;
        safeyolo_records::Store::new(conn).bytes(
            &super::records::view_with_policy(conn, actor, policy)?,
            owner,
            set,
        )?;
        super::records::record_publication(conn, actor, owner, set, &publication, policy)?;
    }
    let mut result = json!({"work":work,"operation_id":operation});
    let document = result["work"].to_string();
    let mut revision = result["work"].clone();
    if let Some(record) = attestation {
        conn.execute("INSERT INTO coord_work_attestations(attestation_id,work_id,room_id,work_version,target_generation,kind,verdict) VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![record["attestation_id"].as_str(),work.work_id,room_id,work.version,work.target_generation,record["kind"].as_str(),record["verdict"].as_str()])?;
        revision["attestation"] = record.clone();
        result["attestation"] = record;
    }
    let revision_document = revision.to_string();
    let content_hash = hash(revision_document.as_bytes());
    conn.execute("INSERT INTO coord_work_revisions(work_id,room_id,version,document_json,content_hash,actor_kind,actor_id,operation_id,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",params![work.work_id,room_id,work.version,revision_document,content_hash,actor.kind(),actor.id(),operation,changed_at])?;
    conn.execute("INSERT INTO coord_work(work_id,room_id,version,state,document_json) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(work_id) DO UPDATE SET version=excluded.version,state=excluded.state,document_json=excluded.document_json",params![work.work_id,room_id,work.version,work.state,document])?;
    stage_attention(conn, work, actor, changed_at, policy)?;
    let event_id = format!("evt-{}", uuid::Uuid::new_v4().simple());
    let timestamp = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|_| WorkError(500, "work timestamp unavailable".into()))?;
    let event_type = format!("coord.work_{action}");
    let event = json!({"schema_version":crate::audit::SCHEMA_VERSION,"event_id":event_id,"ts":timestamp,"event":event_type,"kind":"coord","severity":"low","summary":"Coord work changed","addon":"coord",
        "details":{"actor_kind":actor.kind(),"actor_id":actor.id(),"room_id":room_id,"object_id":work.work_id,"version":work.version,"claim_generation":work.claim_generation,"target_generation":work.target_generation,"attestation_id":result.get("attestation").and_then(|a|a.get("attestation_id")),"content_hash":content_hash,"operation_id":operation,"operation_type":operation_type}});
    conn.execute("INSERT INTO coord_outbox(event_id,destination,event_type,payload_json,created_at) VALUES(?1,'audit-jsonl',?2,?3,?4)", params![event_id,event_type,event.to_string(),changed_at])?;
    Ok(result)
}

fn stage_attention(
    conn: &Connection,
    work: &Work,
    actor: Actor<'_>,
    changed_at: i64,
    policy: Option<&crate::policy::Policy>,
) -> Result<(), WorkError> {
    let recipients = members(conn, &work.room_id, policy)?
        .into_iter()
        .filter(|m| {
            m.participant.principal_kind == "agent"
                && m.participant.permissions.iter().any(|p| p == "receive")
        })
        .filter_map(|m| {
            m.receive_generations
                .first()
                .copied()
                .map(|generation| (m.participant.principal_id, generation))
        })
        .collect::<Vec<_>>();
    for (agent, granted_at) in recipients {
        // A review answer may make a different action ready for its author
        // (for example an explicitly non-independent acceptance decision).
        if !matches!(actor, Actor::Operator)
            && actor.id() == agent
            && !actions::for_source_with_policy(
                conn,
                &work.room_id,
                Actor::Agent(&agent),
                &work.work_id,
                policy,
            )?
            .iter()
            .any(|a| a.requires_action)
        {
            continue;
        }
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let attention = format!("attn-{suffix}");
        conn.execute("INSERT OR IGNORE INTO coord_attention_feeds(recipient_agent_id,last_sequence) VALUES(?1,0)",[&agent])?;
        let sequence:i64 = conn.query_row("UPDATE coord_attention_feeds SET last_sequence=last_sequence+1 WHERE recipient_agent_id=?1 RETURNING last_sequence",[&agent],|r|r.get(0))?;
        conn.execute("INSERT INTO coord_attention_edges(recipient_agent_id,feed_sequence,attention_id,room_id,kind,object_id,revision_or_sequence,membership_granted_at,created_at) VALUES(?1,?2,?3,?4,'work_changed',?5,?6,?7,?8)",params![agent,sequence,attention,work.room_id,work.work_id,work.version,granted_at,changed_at])?;
        conn.execute("INSERT INTO coord_outbox(event_id,destination,event_type,payload_json,created_at) VALUES(?1,'attention-nats','coord.attention_hint',?2,?3)",params![format!("evt-{suffix}"),json!({"attention_id":attention,"recipient_agent_id":agent,"feed_sequence":sequence}).to_string(),changed_at])?;
    }
    Ok(())
}

pub(crate) fn offline(mut value: Value) -> Value {
    if let Some(items) = value.get_mut("items").and_then(Value::as_array_mut) {
        for item in items {
            *item = offline(std::mem::take(item));
        }
    } else if value["factory"].is_object()
        || value["automatic"].as_array().is_some_and(|a| {
            a.iter().any(|r| {
                matches!(
                    r["binding"]["boundary"].as_str(),
                    Some("verify_output" | "publish_check")
                )
            })
        })
    {
        value["acceptance_status"]["recorded_state"] = value["acceptance_status"]["state"].clone();
        value["acceptance_status"]["state"] = json!("pending");
        value["acceptance_status"]["reason"] = json!(
            "current automatic authority has not been read; inspect with coord work show while the proxy is running"
        );
    }
    value
}

#[cfg(test)]
mod tests;
