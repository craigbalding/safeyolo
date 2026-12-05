//! Bounded projections of canonical Work facts. Callers authorize the room in
//! the same transaction before reading; this crate grants no authority.
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

pub mod monitor;
pub mod supervisor;

pub const SCHEMA: &str = include_str!("schema.sql");
const MAX_BYTES: usize = 64 * 1024;

#[derive(Debug)]
pub struct TimelineError(pub u16, pub String);
impl From<rusqlite::Error> for TimelineError {
    fn from(error: rusqlite::Error) -> Self {
        Self(503, format!("timeline store unavailable: {error}"))
    }
}

/// Shared with the participant-action producer. A claim keeps its delivery key.
pub fn action_key(
    room: &Value,
    work: &Value,
    participant: &Value,
    kind: &str,
    basis: Value,
) -> String {
    let input =
        json!({"room":room,"work":work,"participant":participant,"kind":kind,"basis":basis});
    let hash: String = ring::digest::digest(&ring::digest::SHA256, input.to_string().as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("action-{hash}")
}

/// The assigned execution/check/response action, including its closed attempt.
/// Readiness and mutation attribution use this same assignment definition.
pub fn assignment(work: &Value) -> Option<Value> {
    let (kind, participant) = if work["check"].is_object() {
        if work["check"]["independent"] == true
            && (work["check"]["subject"]["producer"].is_null()
                || work["check"]["subject"]["producer"] == work["check"]["reviewer"])
        {
            return None;
        }
        ("answer_check", work["check"]["reviewer"].clone())
    } else if work["challenge"].is_object() {
        ("respond_challenge", work["challenge"]["responder"].clone())
    } else if work["assignee"].is_object() {
        ("execute_work", work["assignee"].clone())
    } else {
        return None;
    };
    let generation = work["claim_generation"].as_i64()? + i64::from(work["state"] == "open");
    Some(
        json!({"key":action_key(&work["room_id"], &work["work_id"], &participant, kind, json!(generation)),
        "kind":kind,"participant":participant,"work_id":work["work_id"],"claim_generation":generation}),
    )
}

/// Retain the first current matching read. No Work version or attention changes.
pub fn record_access(
    conn: &Connection,
    room: &str,
    work: &Value,
    participant: &Value,
    action: &Value,
    at: i64,
) -> rusqlite::Result<()> {
    conn.execute("INSERT INTO coord_work_access(action_key,room_id,work_id,participant_json,action_json,work_version,observed_at) VALUES(?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(action_key) DO NOTHING",
        params![action["key"].as_str(),room,work["work_id"].as_str(),participant.to_string(),action.to_string(),work["version"].as_i64(),at])?;
    Ok(())
}

fn decode(text: &str) -> rusqlite::Result<Value> {
    serde_json::from_str(text).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(error))
    })
}

fn selected(value: &Value, fields: &[&str]) -> Value {
    let mut result = json!({});
    for field in fields {
        if let Some(value) = value.get(field) {
            result[*field] = value.clone();
        }
    }
    result
}

fn boundaries(work: &Value) -> Value {
    let version = &work["version"];
    let mut result = selected(work, &["state", "claim_generation", "target_generation"]);
    if work["output"]["work_version"] == *version {
        result["publication"] = selected(
            &work["output"],
            &[
                "producer",
                "claim_generation",
                "work_version",
                "execution_outcome",
                "published_at",
            ],
        );
        result["publication"]["reference"] = json!({"kind":"output","work_id":work["work_id"],"target_generation":work["target_generation"]});
    }
    if work["continuation"]["previous_work_version"]
        .as_i64()
        .map(|v| v + 1)
        == version.as_i64()
    {
        result["continuation"] = selected(
            &work["continuation"],
            &[
                "author",
                "participant",
                "previous_work_version",
                "claim_generation",
                "selected_at",
            ],
        );
    }
    if work["check"].is_object() {
        result["subject"] = selected(
            &work["check"]["subject"],
            &["reference", "root_work_id", "work_version", "producer"],
        );
        if work["check"]["answer"]["work_version"] == *version {
            result["check_answer"] = selected(
                &work["check"]["answer"],
                &["author", "verdict", "work_version", "answered_at"],
            );
        }
    }
    if work["challenge"].is_object() {
        result["subject"] = selected(
            &work["challenge"]["subject"],
            &["reference", "root_work_id", "work_version", "producer"],
        );
        for field in ["response", "disposition"] {
            if work["challenge"][field]["work_version"] == *version {
                result[field] = selected(
                    &work["challenge"][field],
                    &[
                        "author",
                        "decision",
                        "work_version",
                        "responded_at",
                        "resolved_at",
                    ],
                );
            }
        }
    }
    let decisions: Vec<_> = work["acceptance_decisions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|d| d["work_version"] == *version)
        .map(|d| {
            selected(
                d,
                &[
                    "author",
                    "verdict",
                    "target_generation",
                    "requirements_version",
                    "work_version",
                    "decided_at",
                ],
            )
        })
        .collect();
    if !decisions.is_empty() {
        result["acceptance_decisions"] = json!(decisions);
    }
    result
}

// Every source is restricted to the already-authorized room, including receipts
// and related checks. Raw bodies never leave this query's projection boundary.
const FEED: &str = "WITH scope AS (
 SELECT work_id FROM coord_work WHERE room_id=?1 AND (work_id=?2
 OR json_extract(document_json,'$.check.subject.root_work_id')=?2
 OR json_extract(document_json,'$.challenge.subject.root_work_id')=?2)),
 feed AS (
 SELECT 'revision' source,'revision:'||r.work_id||':'||printf('%020d',r.version) event_id,
 r.created_at at,r.work_id,r.document_json,r.actor_kind,r.actor_id,
 COALESCE((SELECT operation_type FROM coord_operations o WHERE o.principal_kind=r.actor_kind AND o.principal_id=r.actor_id AND o.operation_id=r.operation_id AND json_extract(o.outcome_json,'$.work.work_id')=r.work_id AND json_extract(o.outcome_json,'$.work.version')=r.version LIMIT 1),
 CASE WHEN json_extract(r.document_json,'$.check') IS NOT NULL AND r.version=1 THEN 'coord.work.factory_check' ELSE 'unknown' END) operation
 FROM coord_work_revisions r JOIN scope s ON s.work_id=r.work_id WHERE r.room_id=?1
 UNION ALL
 SELECT 'receipt','receipt:'||o.operation_id,o.created_at,w.work_id,o.outcome_json,o.principal_kind,o.principal_id,o.operation_type
 FROM coord_operations o JOIN coord_work w ON w.work_id=json_extract(o.outcome_json,'$.action.work_id')
 JOIN scope s ON s.work_id=w.work_id WHERE w.room_id=?1 AND o.operation_type='coord.work.receive_action'
 UNION ALL
 SELECT 'access','access:'||a.action_key,a.observed_at,a.work_id,
 json_object('action',json(a.action_json),'version',a.work_version),
 json_extract(a.participant_json,'$.kind'),json_extract(a.participant_json,'$.id'),'read_work'
 FROM coord_work_access a JOIN scope s ON s.work_id=a.work_id WHERE a.room_id=?1
 UNION ALL
 SELECT 'supervisor',o.event_id,o.received_at,o.work_id,o.document_json,
 'agent',o.actor_id,'supervisor.report'
 FROM coord_work_supervisor o JOIN scope s ON s.work_id=o.work_id WHERE o.room_id=?1)
 SELECT source,event_id,at,work_id,document_json,actor_kind,actor_id,operation FROM feed
 WHERE at<=?3 AND (at>?4 OR (at=?4 AND event_id>?5)) ORDER BY at,event_id LIMIT ?6";

/// Paging bounds and source availability for a Work timeline.
pub struct PageOptions<'a> {
    pub after: &'a str,
    pub limit: usize,
    pub stale: bool,
}

/// A cursor fixes the observation cutoff, not a database snapshot. Later pages
/// recheck current authority in the caller and keep open ages at that cutoff.
pub fn page(
    conn: &Connection,
    room: &str,
    name: &str,
    id: &str,
    options: PageOptions<'_>,
    now: i64,
    pending: &[Value],
) -> Result<Value, TimelineError> {
    let PageOptions {
        after,
        limit,
        stale,
    } = options;
    if !(1..=200).contains(&limit) {
        return Err(TimelineError(400, "limit must be 1..200".into()));
    }
    if after.len() > 1024 {
        return Err(TimelineError(400, "invalid timeline cursor".into()));
    }
    let cursor = if after.is_empty() {
        json!({})
    } else {
        serde_json::from_str::<Value>(after)
            .map_err(|_| TimelineError(400, "invalid timeline cursor".into()))?
    };
    if !after.is_empty()
        && (cursor["room"] != room
            || cursor["work"] != id
            || cursor["at"].as_i64().is_none()
            || cursor["cutoff"].as_i64().is_none()
            || cursor["event"].as_str().is_none())
    {
        return Err(TimelineError(
            400,
            "invalid timeline cursor for this Work".into(),
        ));
    }
    let read = || -> Result<Value, TimelineError> {
        let current: String = conn.query_row(
            "SELECT document_json FROM coord_work WHERE room_id=?1 AND work_id=?2",
            params![room, id],
            |r| r.get(0),
        )?;
        let current = decode(&current)?;
        let latest = if stale {
            let last: i64 = conn.query_row("SELECT MAX(at) FROM (SELECT MAX(created_at) at FROM coord_work_revisions WHERE room_id=?1 UNION ALL SELECT MAX(observed_at) FROM coord_work_access WHERE room_id=?1 UNION ALL SELECT MAX(received_at) FROM coord_work_supervisor WHERE room_id=?1 UNION ALL SELECT MAX(o.created_at) FROM coord_operations o JOIN coord_work w ON w.work_id=json_extract(o.outcome_json,'$.action.work_id') WHERE w.room_id=?1 AND o.operation_type='coord.work.receive_action')", [room], |r|r.get::<_,Option<i64>>(0))?.unwrap_or(0);
            last.min(now)
        } else {
            now
        };
        let cutoff = cursor["cutoff"].as_i64().unwrap_or(latest).min(latest);
        let instance: String = conn.query_row("SELECT id FROM instance", [], |r| r.get(0))?;
        let mut result = json!({"schema_version":1,"room_id":room,"room_name":name,"origin_instance_id":instance,"work_id":id,
            "observed_at":cutoff,"source":{"recorder":"coord","clock":"unix_ms","precision_ms":1,"freshness":if stale {"stale"} else if after.is_empty() {"current"} else {"cutoff"}},
            "current":selected(&current,&["version","state","claim_generation","target_generation"]),
            "coverage":{"status":"partial","first_participant_access":"only current matching authenticated Work reads or canonical participant mutations; historical absence remains unknown",
                "observed_execution":"unavailable: access and claimed_at do not establish execution",
                "cause":"unknown: overlapping activity does not establish a blocker"},"pending":[],"events":[],"next_after":null});
        let retained: (i64,i64) = conn.query_row("SELECT COUNT(*),MIN(version) FROM coord_work_revisions WHERE room_id=?1 AND work_id=?2",params![room,id],|r|Ok((r.get(0)?,r.get(1)?)))?;
        result["coverage"]["root_revisions"] = json!({"retained":retained.0,"first_version":retained.1,"through_version":current["version"],"complete":Some(retained.0)==current["version"].as_i64()});
        result["coverage"]["participant_access_limit"] = json!(
            "first retained observation; a failed optional observation is reported to its caller and may leave a gap"
        );
        result["current"]["factory"] = current["factory"]["reference"].clone();
        // State is current at this read, even when events use an earlier cutoff.
        result["current"]["read_at"] = json!(now);
        result["pending"] = json!(waits(conn, room, pending, cutoff)?);
        result["pending_truncated"] = json!(pending.len() > 20);
        let mut invocations = supervisor::invocations(conn, room, id, cutoff)?;
        result["invocations_truncated"] = json!(invocations.len() > 16);
        invocations.truncate(16);
        result["invocations"] = json!(invocations);
        result["coverage"]["supervisor"] = json!(
            "optional authenticated participant reports; guest executable origin is unverified; missing boundaries remain gaps and reported decisions are not confirmed blockers"
        );
        let mut query = conn.prepare(FEED)?;
        let rows = query.query_map(
            params![
                room,
                id,
                cutoff,
                cursor["at"].as_i64().unwrap_or(-1),
                cursor["event"].as_str().unwrap_or(""),
                limit as i64 + 1
            ],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                ))
            },
        )?;
        let mut events = Vec::new();
        let mut bytes = result.to_string().len() + 2048;
        let mut last_position = None;
        for row in rows {
            let (source, key, at, work_id, document, actor_kind, actor_id, operation) = row?;
            if events.len() == limit {
                result["next_after"] = last_position.unwrap_or(Value::Null);
                break;
            }
            let work = decode(&document)?;
            let mut item = json!({"event_id":key,"at":at,"source":source,"work_id":work_id,
                "actor":{"kind":actor_kind,"id":actor_id},"operation":operation,
                "work_version":work["version"],"clock":"unix_ms","precision_ms":1});
            if source == "revision" {
                item["facts"] = boundaries(&work);
                item["assignment"] = assignment(&work).unwrap_or(Value::Null);
                let previous: Option<String> = conn.query_row(
                    "SELECT document_json FROM coord_work_revisions WHERE room_id=?1 AND work_id=?2 AND version=?3-1",
                    params![room,work_id,work["version"].as_i64()],|r|r.get(0)).optional()?;
                if let Some(previous) = previous {
                    let previous = decode(&previous)?;
                    if ["open", "claimed"].contains(&previous["state"].as_str().unwrap_or(""))
                        && let Some(previous_action) = assignment(&previous)
                        && (work["state"] == "done"
                            || work["state"] == "cancelled"
                            || item["assignment"]["key"] != previous_action["key"])
                    {
                        item["ended_handoff"] = wait(conn, room, &previous_action, at)?;
                        item["ended_handoff"]["ended_at"] = json!(at);
                        item["ended_handoff"]["end_operation"] = json!(operation);
                    }
                }
            } else if source == "supervisor" {
                let observed: i64 = conn.query_row(
                    "SELECT observed_at FROM coord_work_supervisor WHERE event_id=?1",
                    [&key],
                    |r| r.get(0),
                )?;
                item["at"] = json!(observed);
                item["received_at"] = json!(at);
                item["clock"] = work["clock"].clone();
                item["observation"] = work.clone();
                item["action"] = work["action"].clone();
                item["work_version"] = work["action"]["work_version"].clone();
            } else {
                item["action"] = work["action"].clone();
                item["work_version"] = if source == "receipt" {
                    work["action"]["work_version"].clone()
                } else {
                    work["version"].clone()
                };
            }
            for generation in ["claim_generation", "target_generation"] {
                item[generation] = if source == "revision" {
                    work[generation].clone()
                } else {
                    work["action"][generation].clone()
                };
            }
            if work["factory"]["reference"].is_object() {
                item["factory"] = work["factory"]["reference"].clone();
            }
            bytes += item.to_string().len() + 1;
            if bytes > MAX_BYTES {
                if events.is_empty() {
                    return Err(TimelineError(503,"timeline metadata or one event exceeds the page byte budget; use the Work read for its full record".into()));
                }
                result["next_after"] = last_position.unwrap_or(Value::Null);
                break;
            }
            last_position = Some(
                json!({"room":room,"work":id,"cutoff":cutoff,"at":at,"event":key})
                    .to_string()
                    .into(),
            );
            events.push(item);
        }
        result["events"] = json!(events);
        Ok(result)
    };
    let result = read()?;
    if result.to_string().len() > MAX_BYTES {
        return Err(TimelineError(
            503,
            "timeline metadata exceeds the page byte budget; use the Work read for its full record"
                .into(),
        ));
    }
    Ok(result)
}

fn duration(start: Option<i64>, end: Option<i64>) -> Value {
    start
        .zip(end)
        .and_then(|(a, b)| b.checked_sub(a))
        .filter(|n| *n >= 0)
        .map_or(Value::Null, |v| json!(v))
}

pub fn waits(
    conn: &Connection,
    room: &str,
    pending: &[Value],
    cutoff: i64,
) -> rusqlite::Result<Vec<Value>> {
    pending
        .iter()
        .take(20)
        .map(|action| wait(conn, room, action, cutoff))
        .collect()
}

fn wait(conn: &Connection, room: &str, action: &Value, cutoff: i64) -> rusqlite::Result<Value> {
    let id = action["work_id"].as_str().unwrap_or("");
    let key = action["key"].as_str().unwrap_or("");
    let participant = &action["participant"];
    let generation = action["attempt_generation"]
        .as_i64()
        .or_else(|| action["claim_generation"].as_i64())
        .unwrap_or(0);
    // Select the earliest compatible assignment and participant mutation in SQL.
    // The Rust reader never collects an attempt's cumulative revision bodies.
    let row = |participant_only: bool| -> rusqlite::Result<Option<(Value, i64, String)>> {
        let mut query = conn.prepare("SELECT document_json,created_at,operation FROM (
            SELECT r.document_json,r.version,r.created_at,r.actor_kind,r.actor_id,
            (SELECT operation_type FROM coord_operations o WHERE o.principal_kind=r.actor_kind AND o.principal_id=r.actor_id AND o.operation_id=r.operation_id AND json_extract(o.outcome_json,'$.work.work_id')=r.work_id AND json_extract(o.outcome_json,'$.work.version')=r.version LIMIT 1) operation
            FROM coord_work_revisions r WHERE room_id=?1 AND work_id=?2 AND created_at<=?3
            AND json_extract(document_json,'$.claim_generation') + CASE WHEN json_extract(document_json,'$.state')='open' THEN 1 ELSE 0 END = ?4
            AND COALESCE(json_extract(document_json,'$.check.reviewer.kind'),json_extract(document_json,'$.challenge.responder.kind'),json_extract(document_json,'$.assignee.kind'))=?5
            AND COALESCE(json_extract(document_json,'$.check.reviewer.id'),json_extract(document_json,'$.challenge.responder.id'),json_extract(document_json,'$.assignee.id'))=?6)
            WHERE (?7=0 AND json_extract(document_json,'$.state') IN ('open','claimed'))
                OR (?7=1 AND actor_kind=?5 AND actor_id=?6 AND operation NOT IN ('coord.work.continue','coord.work.release','coord.work.reassign'))
            ORDER BY version LIMIT 1")?;
        let raw: Option<(String, i64, String)> = query
            .query_row(
                params![
                    room,
                    id,
                    cutoff,
                    generation,
                    participant["kind"].as_str(),
                    participant["id"].as_str(),
                    participant_only
                ],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get::<_, Option<String>>(2)?
                            .unwrap_or_else(|| "unknown".into()),
                    ))
                },
            )
            .optional()?;
        raw.map(|(document, at, op)| Ok((decode(&document)?, at, op)))
            .transpose()
    };
    let readiness = row(false)?
        .filter(|(work, _, _)| assignment(work).is_some_and(|a| a["key"] == key))
        .and_then(|(work, at, operation)| {
            let continuation = &work["continuation"];
            if continuation["claim_generation"] == generation
                && continuation["participant"] == *participant
            {
                continuation["selected_at"]
                    .as_i64()
                    .map(|at| (at, "work.continuation.selected_at"))
            } else if work["version"] == 1
                || ["coord.work.release", "coord.work.reassign"].contains(&operation.as_str())
            {
                Some((at, "coord_work_revisions.created_at"))
            } else {
                None
            }
        })
        .or_else(|| {
            action["ready_at"]
                .as_i64()
                .filter(|at| *at <= cutoff)
                .zip(action["ready_at_source"].as_str())
        });
    let ready = readiness.map(|(at, _)| at);
    let mut access = row(true)?.filter(|(work,_,_)|assignment(work).is_some_and(|a|a["key"]==key))
        .map(|(work,at,operation)|json!({"at":at,"source":"coord_work_revisions","operation":operation,"work_version":work["version"]}));
    let receipt: Option<i64> = conn.query_row("SELECT created_at FROM coord_operations WHERE principal_kind=?1 AND principal_id=?2 AND operation_type='coord.work.receive_action' AND operation_id=?3 AND created_at<=?4",params![participant["kind"].as_str(),participant["id"].as_str(),key,cutoff],|r|r.get(0)).optional()?;
    let read: Option<(i64,i64)> = conn.query_row("SELECT observed_at,work_version FROM coord_work_access WHERE room_id=?1 AND action_key=?2 AND observed_at<=?3",params![room,key,cutoff],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    if let Some((at, version)) = read
        && access
            .as_ref()
            .and_then(|a| a["at"].as_i64())
            .is_none_or(|old| at < old)
    {
        access = Some(
            json!({"at":at,"source":"coord_work_access","operation":"read_work","work_version":version}),
        );
    }
    let first = access.as_ref().and_then(|a| a["at"].as_i64());
    let overlap = ready
        .map(|at| {
            supervisor::overlap(
                conn,
                room,
                participant["id"].as_str().unwrap_or(""),
                key,
                at,
                cutoff,
            )
        })
        .transpose()?
        .flatten();
    let decision = supervisor::decision(conn, room, key, cutoff)?;
    Ok(
        json!({"action":action,"ready_at":ready,"action_received_at":receipt,"receipt_observer":if receipt.is_some() {participant.clone()} else {Value::Null},"receipt_origin":"authenticated participant route; supervisor/process origin is not recorded","ready_at_source":readiness.map(|(_,source)|source),"first_participant_access":access,"overlap":overlap,
        "open_age_ms":duration(ready,Some(cutoff)),"ready_to_receipt_ms":duration(ready,receipt),"ready_to_access_ms":duration(ready,first),
        "cause":decision.unwrap_or_else(||json!("unknown")),"observed_execution":null,"age_cutoff":cutoff}),
    )
}

#[cfg(test)]
mod tests;
