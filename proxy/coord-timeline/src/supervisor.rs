//! Structured guest reports authenticate the participant, not the executable.
//! In particular, a guest report cannot become a trusted scheduling assertion.
use super::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invocation {
    pub id: String,
    pub harness: String,
    pub prepared_at: i64,
    pub spawned_at: Option<i64>,
    pub startup_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub finish: Option<String>,
    pub exit_code: Option<i32>,
    pub exit_signal: Option<i32>,
}

impl Invocation {
    pub fn validate(&self) -> Result<(), TimelineError> {
        let i = self;
        if i.id.len() != 43
            || !i.id.starts_with("invocation-")
            || !i.id[11..]
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || !["codex", "pi", "claude"].contains(&i.harness.as_str())
            || i.prepared_at < 0
            || [i.spawned_at, i.startup_at, i.finished_at]
                .into_iter()
                .flatten()
                .any(|at| at < 0)
            || (i.startup_at.is_some() && i.spawned_at.is_none())
            || i.finished_at.is_some() != i.finish.is_some()
            || i.finish
                .as_deref()
                .is_some_and(|s| !["exit", "interrupted"].contains(&s))
        {
            return Err(TimelineError(400, "invalid supervisor invocation".into()));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Report {
    Invocation {
        invocation: Invocation,
        actions: Vec<Value>,
    },
    Capacity {
        action: Value,
        observed_at: i64,
        cursor: u64,
    },
}

impl Report {
    pub fn actions(&self) -> &[Value] {
        match self {
            Self::Invocation { actions, .. } => actions,
            Self::Capacity { action, .. } => std::slice::from_ref(action),
        }
    }

    pub fn validate(&self) -> Result<(), TimelineError> {
        let invalid = || TimelineError(400, "invalid supervisor observation".into());
        if self.actions().is_empty() || self.actions().len() > 16 {
            return Err(invalid());
        }
        match self {
            Self::Invocation { invocation, .. } => invocation.validate()?,
            Self::Capacity { observed_at, .. } if *observed_at < 0 => return Err(invalid()),
            _ => {}
        }
        Ok(())
    }
}

fn digest(value: Value) -> String {
    ring::digest::digest(&ring::digest::SHA256, value.to_string().as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The caller checks every action against its canonical revision and reporter.
/// Replay keeps the first receipt time; a changed event conflicts atomically.
pub fn record(
    conn: &Connection,
    room: &str,
    actor: &str,
    report: &Report,
    received: i64,
) -> Result<(), TimelineError> {
    record_with_origin(conn, room, actor, report, received, false, None)
}

/// Called only by the host-owned dispatcher, never by a participant report
/// route. Its checkpoint and event clock belong to the same host as Coord.
pub fn record_host(
    conn: &Connection,
    room: &str,
    actor: &str,
    report: &Report,
    received: i64,
    blocker: Option<(&str, Option<&str>)>,
) -> Result<(), TimelineError> {
    record_with_origin(conn, room, actor, report, received, true, blocker)
}

fn record_with_origin(
    conn: &Connection,
    room: &str,
    actor: &str,
    report: &Report,
    received: i64,
    host: bool,
    blocker: Option<(&str, Option<&str>)>,
) -> Result<(), TimelineError> {
    report.validate()?;
    let origin = if host {
        "protected_host_supervisor"
    } else {
        "authenticated_participant_report"
    };
    if let Report::Invocation {
        invocation,
        actions,
    } = report
    {
        let mut query = conn.prepare("SELECT DISTINCT action_key FROM coord_work_supervisor WHERE room_id=?1 AND actor_id=?2 AND invocation_id=?3 AND json_extract(document_json,'$.origin')=?4 ORDER BY action_key")?;
        let retained: Vec<String> = query
            .query_map(params![room, actor, invocation.id, origin], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        let requested: std::collections::BTreeSet<_> = actions
            .iter()
            .filter_map(|a| a["key"].as_str().map(str::to_owned))
            .collect();
        if !retained.is_empty() && retained != requested.into_iter().collect::<Vec<_>>() {
            return Err(TimelineError(
                409,
                "supervisor invocation batch conflicts with retained observation".into(),
            ));
        }
    }
    let mut boundaries = Vec::new();
    let invocation = match report {
        Report::Invocation { invocation: i, .. } => {
            boundaries.push(("prepared", i.prepared_at));
            if let Some(at) = i.spawned_at {
                boundaries.push(("spawn", at));
            }
            if let Some(at) = i.startup_at {
                boundaries.push(("harness_start", at));
            }
            if let Some(at) = i.finished_at {
                boundaries.push((i.finish.as_deref().unwrap(), at));
            }
            Some(i)
        }
        Report::Capacity { observed_at, .. } => {
            boundaries.push(("checkpoint_capacity", *observed_at));
            None
        }
    };
    for action in report.actions() {
        if let Some(i) = invocation
            && let Some(finish) = &i.finish
        {
            let terminal: Option<(String, i64)> = conn.query_row(
                "SELECT json_extract(document_json,'$.kind'),observed_at FROM coord_work_supervisor
                 WHERE actor_id=?1 AND invocation_id=?2 AND action_key=?3
                 AND json_extract(document_json,'$.origin')=?4
                 AND json_extract(document_json,'$.kind') IN ('exit','interrupted') LIMIT 1",
                params![actor,i.id,action["key"].as_str(),origin], |r| Ok((r.get(0)?,r.get(1)?))).optional()?;
            if terminal.is_some_and(|old| old != (finish.clone(), i.finished_at.unwrap())) {
                return Err(TimelineError(
                    409,
                    "supervisor invocation terminal conflicts with retained observation".into(),
                ));
            }
        }
        for (kind, at) in &boundaries {
            let identity = match report {
                Report::Invocation { invocation, .. } => json!(invocation.id),
                Report::Capacity { cursor, .. } => json!(cursor),
            };
            let event_id = format!(
                "{}:{}",
                if host {
                    "host-supervisor"
                } else {
                    "supervisor"
                },
                digest(json!([actor, identity, kind, action["key"]]))
            );
            let mut document = json!({"kind":kind,"action":action,
                "origin":"authenticated_participant_report","process_origin":"unverified",
                "trusted_scheduler":false,"clock":"reporter_unix_ms","precision_ms":1});
            if host {
                document["origin"] = json!("protected_host_supervisor");
                document["process_origin"] = json!("host_launch_owner");
                document["trusted_scheduler"] = json!(true);
                document["clock"] = json!("coord_host_unix_ms");
                document["clock_alignment"] =
                    json!("same host system clock as canonical readiness");
                document["boundary"] = json!("host dispatch to guest transport");
            }
            if let Some(i) = invocation {
                document["invocation_id"] = json!(i.id);
                document["harness"] = json!(i.harness);
                document["prepared_at"] = json!(i.prepared_at);
                if matches!(*kind, "exit" | "interrupted") {
                    document["exit_code"] = json!(i.exit_code);
                    document["exit_signal"] = json!(i.exit_signal);
                }
                if *kind == "harness_start" {
                    document["boundary"] = json!(match i.harness.as_str() {
                        "pi" => "agent_start",
                        "claude" => "system.init",
                        _ => "turn.started",
                    });
                    // This is a host observation of guest output, not proof
                    // that the untrusted guest executed the named harness.
                    if host {
                        document["process_origin"] = json!("unverified_guest_harness");
                    }
                }
            } else {
                document["reason"] = json!("checkpoint_capacity");
                document["blocking_invocation_id"] = Value::Null;
                document["blocking_work_id"] = Value::Null;
                document["cause"] = json!("reported_decision");
                if host {
                    document["cause"] = json!("witnessed_scheduling_decision");
                    document["blocking_invocation_id"] = json!(blocker.map(|b| b.0));
                    document["blocking_work_id"] = json!(blocker.and_then(|b| b.1));
                }
            }
            let encoded = document.to_string();
            let old: Option<(i64, String)> = conn
                .query_row(
                    "SELECT observed_at,document_json FROM coord_work_supervisor WHERE event_id=?1",
                    [&event_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some(old) = old {
                if old != (*at, encoded) {
                    return Err(TimelineError(
                        409,
                        "supervisor event identity conflicts with retained observation".into(),
                    ));
                }
                continue;
            }
            conn.execute(
                "INSERT INTO coord_work_supervisor VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    event_id,
                    invocation.map(|i| &i.id),
                    room,
                    action["work_id"].as_str(),
                    action["key"].as_str(),
                    actor,
                    at,
                    received,
                    encoded
                ],
            )?;
        }
    }
    Ok(())
}

/// One duration per invocation, even when several selected actions shared it.
/// Room scoping happens before reading; no other room's batch is projected.
pub fn invocations(
    conn: &Connection,
    room: &str,
    work: &str,
    cutoff: i64,
) -> rusqlite::Result<Vec<Value>> {
    let mut query = conn.prepare("SELECT invocation_id,actor_id,
        MIN(CASE WHEN json_extract(document_json,'$.kind')='prepared' THEN observed_at END),
        MIN(CASE WHEN json_extract(document_json,'$.kind')='spawn' THEN observed_at END),
        MIN(CASE WHEN json_extract(document_json,'$.kind')='harness_start' THEN observed_at END),
        MIN(CASE WHEN json_extract(document_json,'$.kind') IN ('exit','interrupted') THEN observed_at END),
        MAX(received_at),MAX(CASE WHEN json_extract(document_json,'$.kind') IN ('exit','interrupted') THEN json_extract(document_json,'$.kind') END),json_extract(document_json,'$.origin')
        FROM coord_work_supervisor WHERE room_id=?1 AND work_id=?2 AND received_at<=?3
        AND invocation_id IS NOT NULL GROUP BY actor_id,invocation_id,json_extract(document_json,'$.origin') ORDER BY MIN(received_at) DESC LIMIT 17")?;
    query.query_map(params![room,work,cutoff], |r| {
        let prepared: Option<i64> = r.get(2)?;
        let spawn: Option<i64> = r.get(3)?;
        let startup: Option<i64> = r.get(4)?;
        let finish: Option<i64> = r.get(5)?;
        let origin: String = r.get(8)?;
        let host = origin == "protected_host_supervisor";
        Ok(json!({"invocation_id":r.get::<_,String>(0)?,"actor":{"kind":"agent","id":r.get::<_,String>(1)?},
            "prepared_at":prepared,"spawned_at":spawn,"harness_startup_at":startup,"finished_at":finish,
            "duration_ms":duration(spawn,finish),"duration_scope":"shared invocation; count once by origin, actor and invocation_id",
            "last_received_at":r.get::<_,i64>(6)?,"origin":origin,"process_origin":if host {"host_launch_owner"} else {"unverified"},
            "clock":if host {"coord_host_unix_ms"} else {"reporter_unix_ms"},
            "finish":r.get::<_,Option<String>>(7)?,
            "coverage":if spawn.is_none(){"spawn unobserved; a process may have started before the checkpoint"}else if finish.is_none(){"exit unobserved; running or missing observation"}else{"reported boundaries; interruption time is cleanup observation, not original exit time"}}))
    })?.collect()
}

/// A report overlapping readiness never establishes a scheduling cause. Only
/// this readable room contributes identities, even if a private batch overlaps.
pub fn overlap(
    conn: &Connection,
    room: &str,
    actor: &str,
    action: &str,
    ready: i64,
    cutoff: i64,
) -> rusqlite::Result<Option<Value>> {
    conn.query_row("SELECT invocation_id,json_extract(document_json,'$.origin') FROM coord_work_supervisor
        WHERE room_id=?1 AND actor_id=?2 AND invocation_id IS NOT NULL AND received_at<=?5
        GROUP BY invocation_id,json_extract(document_json,'$.origin') HAVING
        MIN(CASE WHEN json_extract(document_json,'$.kind')='spawn' THEN observed_at END)<=?4
        AND COALESCE(MIN(CASE WHEN json_extract(document_json,'$.kind') IN ('exit','interrupted') THEN observed_at END),?4)>=?4
        AND MAX(action_key=?3)=0 ORDER BY MIN(received_at) DESC LIMIT 1",
        params![room,actor,action,ready,cutoff], |r| {
            let origin: String = r.get(1)?;
            let host = origin == "protected_host_supervisor";
            Ok(json!({"invocation_id":r.get::<_,String>(0)?,
                "status":if host {"observed_interval_overlap"} else {"reported_interval_overlap"},
                "cause":"unknown","origin":origin,
                "clock_alignment":if host {"same host system clock as canonical readiness"} else {"reporter clock versus Coord clock; alignment unverified"}}))
        }).optional()
}

/// The recorded decision applies only to this action in the authorized room.
pub fn decision(
    conn: &Connection,
    room: &str,
    action: &str,
    cutoff: i64,
) -> rusqlite::Result<Option<Value>> {
    conn.query_row("SELECT event_id,document_json,observed_at FROM coord_work_supervisor
        WHERE room_id=?1 AND action_key=?2 AND received_at<=?3
        AND json_extract(document_json,'$.origin')='protected_host_supervisor'
        AND json_extract(document_json,'$.kind')='checkpoint_capacity'
        ORDER BY observed_at DESC LIMIT 1", params![room,action,cutoff], |r| {
            let document: Value = serde_json::from_str(&r.get::<_,String>(1)?).map_err(|e|rusqlite::Error::FromSqlConversionFailure(1,rusqlite::types::Type::Text,Box::new(e)))?;
            let name: String = conn.query_row("SELECT name FROM rooms WHERE room_id=?1",[room],|r|r.get(0))?;
            Ok(json!({"status":"observed","kind":"checkpoint_capacity",
                "source":{"origin":"protected_host_supervisor","event_id":r.get::<_,String>(0)?},
                "at":r.get::<_,i64>(2)?,"clock":"coord_host_unix_ms",
                "blocking_invocation_id":document["blocking_invocation_id"],
                "blocking_work":if document["blocking_work_id"].is_string(){json!({"room_name":name,"work_id":document["blocking_work_id"]})}else{Value::Null}}))
        }).optional()
}
