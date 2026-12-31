//! Authenticated work requests use the same transactional core as the operator.
use super::*;
use crate::coord_rooms::work::{self, Actor, Mutation};

pub(super) async fn respond(
    request: Request<'_>,
    client: &CoordClient,
    room: &str,
    principal: &str,
    payload: Option<&[u8]>,
    runtime_state: Option<&crate::RuntimeState>,
) -> Outcome<'static> {
    if !["GET", "POST"].contains(&request.method) {
        return response(
            405,
            json!({"error":"Method Not Allowed","allowed":["GET","POST"]}),
        );
    }
    let mut mutation = if request.method == "POST" {
        let Some(payload) = payload else {
            return response(400, json!({"error":"body required"}));
        };
        let Ok(Value::Object(mut document)) = serde_json::from_slice::<Value>(payload) else {
            return response(400, json!({"error":"JSON body must be an object"}));
        };
        if document.get("action").and_then(Value::as_str) == Some("observe_supervisor") {
            if runtime_state.is_some_and(|state| {
                state.read().ok().is_none_or(|runtime| {
                    runtime
                        .policy
                        .as_ref()
                        .is_none_or(|policy| !client.work_caller_current(policy))
                })
            }) {
                return response(403, json!({"error":"requester run changed"}));
            }
            document.remove("action");
            let observation = document.remove("observation");
            if !document.is_empty() || observation.is_none() {
                return response(
                    400,
                    json!({"error":"expected only a structured supervisor observation"}),
                );
            }
            return observe_supervisor(client, room, principal, observation.unwrap()).await;
        }
        let operation = match document.remove("operation_id") {
            None => None,
            Some(Value::String(id)) => Some(id),
            _ => return response(400, json!({"error":"operation_id must be a string"})),
        };
        let mutation = match serde_json::from_value::<Mutation>(Value::Object(document)) {
            Ok(value) => value,
            Err(error) => {
                return response(
                    400,
                    json!({"error":format!("invalid work mutation: {error}")}),
                );
            }
        };
        Some((mutation, operation))
    } else {
        None
    };
    let fields = [
        "work_id",
        "after",
        "state",
        "limit",
        "attestations",
        "outputs",
        "reviews",
        "version",
        "actions",
        "include_received",
        "invocation_id",
        "timeline",
        "applicability",
    ]
    .map(|key| query_parameter(request.path_and_query, key));
    let [
        Ok(work_id),
        Ok(after),
        Ok(state),
        Ok(limit),
        Ok(attestations),
        Ok(outputs),
        Ok(reviews),
        Ok(version),
        Ok(actions),
        Ok(include_received),
        Ok(invocation_id),
        Ok(timeline),
        Ok(applicability),
    ] = fields
    else {
        return response(400, json!({"error":"invalid work query"}));
    };
    let after = after.unwrap_or_default();
    let applicability = match applicability.as_deref() {
        None | Some("false") => false,
        Some("true")
            if work_id.is_some()
                && request.method == "GET"
                && [
                    &attestations,
                    &outputs,
                    &reviews,
                    &version,
                    &actions,
                    &include_received,
                    &invocation_id,
                    &timeline,
                ]
                .iter()
                .all(|v| v.is_none()) =>
        {
            true
        }
        _ => {
            return response(
                400,
                json!({"error":"applicability=true requires a single current Work GET and excludes other views"}),
            );
        }
    };
    let timeline = match timeline.as_deref() {
        None | Some("false") => false,
        Some("true") if work_id.is_some() && request.method == "GET" => true,
        _ => return response(400, json!({"error":"timeline=true requires a Work GET"})),
    };
    if timeline
        && [
            attestations.as_ref(),
            outputs.as_ref(),
            reviews.as_ref(),
            version.as_ref(),
            actions.as_ref(),
            include_received.as_ref(),
            invocation_id.as_ref(),
        ]
        .iter()
        .any(|v| v.is_some())
    {
        return response(400, json!({"error":"timeline excludes other work views"}));
    }
    let actions = match actions.as_deref() {
        None | Some("false") => false,
        Some("true") if work_id.is_some() => true,
        _ => return response(400, json!({"error":"actions=true requires work_id"})),
    };
    let include_received = match include_received.as_deref() {
        None | Some("false") => false,
        Some("true") if actions => true,
        _ => {
            return response(
                400,
                json!({"error":"include_received=true requires actions=true"}),
            );
        }
    };
    if actions
        && [
            attestations.as_deref(),
            outputs.as_deref(),
            reviews.as_deref(),
            version.as_deref(),
        ]
        .iter()
        .any(|v| v.is_some())
    {
        return response(400, json!({"error":"actions excludes other work views"}));
    }
    let attestations = match attestations.as_deref() {
        None | Some("false") => false,
        Some("true") if work_id.is_some() => true,
        _ => {
            return response(
                400,
                json!({"error":"attestations must be true or false; true requires work_id"}),
            );
        }
    };
    let outputs = match outputs.as_deref() {
        None | Some("false") => false,
        Some("true") if work_id.is_some() && !attestations => true,
        _ => {
            return response(
                400,
                json!({"error":"outputs must be true or false; true requires work_id and excludes attestations"}),
            );
        }
    };
    let after_version = if outputs {
        match after.parse::<i64>() {
            Ok(v) => v,
            Err(_) if after.is_empty() => 0,
            Err(_) => return response(400, json!({"error":"invalid output after version"})),
        }
    } else {
        0
    };
    let reviews = match reviews.as_deref() {
        None | Some("false") => false,
        Some("true") if work_id.is_some() && !outputs && !attestations => true,
        _ => {
            return response(
                400,
                json!({"error":"reviews=true requires work_id and excludes outputs/attestations"}),
            );
        }
    };
    let version = match version {
        None => None,
        Some(v) if work_id.is_some() && !outputs && !attestations && !reviews => {
            match v.parse::<i64>() {
                Ok(v) if v > 0 => Some(v),
                _ => return response(400, json!({"error":"version must be positive"})),
            }
        }
        _ => {
            return response(
                400,
                json!({"error":"version requires a single work revision read"}),
            );
        }
    };
    let limit = match limit.as_deref().unwrap_or("50").parse::<usize>() {
        Ok(value) => value,
        Err(_) => return response(400, json!({"error":"invalid work page limit"})),
    };
    if let Some(state) = runtime_state
        && let Some((mutation, operation)) = mutation.take()
    {
        let Some(root) = client.instance_root.as_deref() else {
            return response(503, json!({"error":"current Work instance unavailable"}));
        };
        if state.read().ok().is_none_or(|r| {
            r.policy
                .as_ref()
                .is_none_or(|p| !client.work_caller_current(p))
        }) {
            return response(403, json!({"error":"requester run changed"}));
        }
        let actor = client
            .remote
            .as_ref()
            .map_or(Actor::Agent(principal), Actor::Remote);
        let caller_check = {
            let caller = client.clone();
            std::sync::Arc::new(move |policy: &crate::policy::Policy| {
                caller.work_caller_current(policy)
            })
        };
        return match work::automatic::mutate(
            state,
            root,
            room,
            actor,
            mutation,
            operation.as_deref(),
            Some(caller_check),
        )
        .await
        {
            Ok(value) => {
                if let Some(room_id) = value.pointer("/work/room_id").and_then(Value::as_str) {
                    client.owner.notify_work_changed(room_id);
                }
                response(200, value)
            }
            Err(error) => response(error.0, json!({"error":error.1})),
        };
    }
    let db = client.owner.data_dir.join("v0.db");
    let room = room.to_owned();
    let principal = principal.to_owned();
    let remote = client.remote.clone();
    let caller = client.clone();
    let was_mutation = mutation.is_some();
    let result = tokio::task::spawn_blocking(move || {
        caller
            .bound_current()
            .map_err(|_| work::WorkError(403, "requester run changed".into()))?;
        let active_policy = caller
            .current_policy()
            .map_err(|_| work::WorkError(503, "work policy unavailable".into()))?;
        let mut conn = open_db(&db, mutation.is_some())
            .map_err(|_| work::WorkError(503, "work store unavailable".into()))?;
        let actor = remote
            .as_ref()
            .map_or(Actor::Agent(&principal), Actor::Remote);
        match mutation {
            Some((mutation, operation)) => work::mutate(
                caller
                    .instance_root
                    .as_deref()
                    .zip(caller.policy_file.as_deref()),
                &mut conn,
                &room,
                actor,
                mutation,
                operation.as_deref(),
            ),
            None if invocation_id.is_some() => work::automatic::prerequisite::read_with_policy(
                &conn,
                &room,
                actor,
                invocation_id.as_deref().unwrap(),
                active_policy.as_deref(),
            ),
            None => match work_id {
                Some(id) if applicability => work::assessment::read_with_policy(
                    &mut conn,
                    &room,
                    actor,
                    &id,
                    active_policy.as_deref(),
                ),
                Some(id) if timeline => work::timeline::read(
                    &mut conn,
                    &room,
                    actor,
                    &id,
                    safeyolo_coord_timeline::PageOptions {
                        after: &after,
                        limit,
                        stale: false,
                    },
                    active_policy.as_deref(),
                ),
                Some(id) if actions => work::actions::read_with_policy(
                    &mut conn,
                    &room,
                    actor,
                    &id,
                    include_received,
                    active_policy.as_deref(),
                ),
                Some(id) if reviews => work::reviews::list_with_policy(
                    &mut conn,
                    &room,
                    actor,
                    &id,
                    &after,
                    limit,
                    active_policy.as_deref(),
                ),
                Some(id) if version.is_some() => work::read_at_version_with_policy(
                    &mut conn,
                    &room,
                    actor,
                    &id,
                    version.unwrap(),
                    active_policy.as_deref(),
                ),
                Some(id) if outputs => work::outputs::list_with_policy(
                    &mut conn,
                    &room,
                    actor,
                    &id,
                    after_version,
                    limit,
                    active_policy.as_deref(),
                ),
                Some(id) if attestations => work::attestations::list_with_policy(
                    &mut conn,
                    &room,
                    actor,
                    &id,
                    &after,
                    limit,
                    active_policy.as_deref(),
                ),
                Some(id) => {
                    let mut value = work::read_with_policy(
                        &mut conn,
                        &room,
                        actor,
                        &id,
                        active_policy.as_deref(),
                    )?;
                    // Telemetry has its own short write, after the successful read.
                    // A read-only or busy store must not prevent ordinary progress.
                    let observed = open_db(&db, true)
                        .map_err(|_| {
                            work::WorkError(503, "participant observation store unavailable".into())
                        })
                        .and_then(|mut writer| {
                            writer.busy_timeout(std::time::Duration::from_millis(50))?;
                            work::timeline::observe_read_with_policy(
                                &mut writer,
                                &room,
                                actor,
                                &id,
                                value["version"].as_i64().unwrap(),
                                &value["acceptance_status"],
                                active_policy.as_deref(),
                            )
                        });
                    if let Err(error) = observed {
                        value["participant_observation"] =
                            json!({"status":"unavailable","detail":error.1});
                    }
                    Ok(value)
                }
                None => work::list_with_policy(
                    &mut conn,
                    &room,
                    actor,
                    &after,
                    limit,
                    state.as_deref(),
                    active_policy.as_deref(),
                ),
            },
        }
    })
    .await;
    match result {
        Ok(Ok(value)) => {
            if was_mutation
                && let Some(room_id) = value.pointer("/work/room_id").and_then(Value::as_str)
            {
                client.owner.notify_work_changed(room_id);
            }
            response(200, value)
        }
        Ok(Err(error)) => response(error.0, json!({"error":error.1})),
        Err(_) => response(503, json!({"error":"work store unavailable"})),
    }
}

/// A separate optional write: no Work revision, receipt, attention or acceptance.
/// The route proves the reporter and canonical action, never guest code origin.
async fn observe_supervisor(
    client: &CoordClient,
    room: &str,
    principal: &str,
    document: Value,
) -> Outcome<'static> {
    let report =
        match serde_json::from_value::<safeyolo_coord_timeline::supervisor::Report>(document) {
            Ok(report) => report,
            Err(_) => return response(400, json!({"error":"invalid supervisor observation"})),
        };
    let client = client.clone();
    let room = room.to_owned();
    let principal = principal.to_owned();
    let result = tokio::task::spawn_blocking(move || {
        client.bound_current().map_err(|_| work::WorkError(403,"requester run changed".into()))?;
        let policy = client.current_policy().map_err(|_| work::WorkError(503,"work policy unavailable".into()))?;
        let mut conn = open_db(&client.owner.data_dir.join("v0.db"), true)
            .map_err(|_| work::WorkError(503,"supervisor observation store unavailable".into()))?;
        conn.busy_timeout(std::time::Duration::from_millis(50))?;
        let tx = conn.transaction()?;
        let actor = client.remote.as_ref().map_or(Actor::Agent(&principal), Actor::Remote);
        let room_id = work::authorize_with_policy(&tx, &room, actor, true, policy.as_deref())?;
        report.validate().map_err(|e| work::WorkError(e.0,e.1))?;
        for value in report.actions() {
            let action: work::actions::Action = serde_json::from_value(value.clone())
                .map_err(|_|work::WorkError(400,"invalid supervisor action".into()))?;
            let revision:Option<String> = tx.query_row("SELECT document_json FROM coord_work_revisions WHERE room_id=?1 AND work_id=?2 AND version=?3",
                rusqlite::params![room_id,action.work_id,action.work_version],|r|r.get(0)).optional()?;
            let historical = serde_json::from_str::<work::Work>(&revision.ok_or_else(||work::WorkError(404,"Work revision not found or not accessible".into()))?)?;
            let status = work::acceptance::status_with_policy(&tx, &historical, policy.as_deref())?;
            if !work::actions::for_work_with_status(&historical, actor, &status)?.contains(&action) {
                return Err(work::WorkError(403,"observation does not match the reporter's canonical action".into()));
            }
        }
        let received_at = (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64;
        safeyolo_coord_timeline::supervisor::record(&tx, &room_id, &principal, &report, received_at)
            .map_err(|e| work::WorkError(e.0,e.1))?;
        tx.commit()?;
        Ok::<_,work::WorkError>(json!({"status":"recorded","origin":"authenticated_participant_report","process_origin":"unverified"}))
    }).await;
    match result {
        Ok(Ok(value)) => response(200, value),
        Ok(Err(error)) => response(error.0, json!({"error":error.1})),
        Err(_) => response(
            503,
            json!({"error":"supervisor observation store unavailable"}),
        ),
    }
}
