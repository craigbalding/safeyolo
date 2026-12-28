//! Browser surface on the paired Commander listener. The cookie never
//! authorizes generic Admin requests or leaves this listener.
use std::path::PathBuf;

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::{
    Method, Request as HttpRequest, Response, StatusCode as Status, body::Incoming, header,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::super::{
    open,
    work::{self, Actor},
};
use super::{Request, Selection, WorkError, items, members};
use crate::{
    RuntimeState,
    admin_api::AdminBody,
    command_centre::{Host, devices::browser},
};

mod voice;

const PREFIX: &str = "/coord-chat/";

pub(crate) fn matches(path: &str) -> bool {
    path.starts_with(PREFIX)
}

fn response(
    status: Status,
    content_type: &str,
    body: Bytes,
    cookie: Option<&str>,
) -> Response<AdminBody> {
    let mut response = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::REFERRER_POLICY, "no-referrer")
        .header(header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; media-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
    if let Some(cookie) = cookie {
        response = response.header(header::SET_COOKIE, cookie);
    }
    response
        .body(Full::new(body).map_err(|never| match never {}).boxed())
        .expect("fixed Coord task response")
}

fn json_response(status: Status, value: Value) -> Response<AdminBody> {
    response(
        status,
        "application/json",
        Bytes::from(value.to_string()),
        None,
    )
}

fn error(status: Status, message: &str) -> Response<AdminBody> {
    json_response(status, json!({"error":message}))
}

fn browser_session<'a>(
    headers: &'a header::HeaderMap,
    data: &std::path::Path,
) -> Result<Option<(&'a str, String)>, crate::Error> {
    let mut sessions = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|part| part.trim().split_once('='))
        .filter_map(|(name, value)| (name == browser::COOKIE).then_some(value));
    match (sessions.next(), sessions.next()) {
        (Some(session), None) => Ok(browser::session_id(data, session)?.map(|id| (session, id))),
        _ => Ok(None),
    }
}

fn pairing_cookie(token: &str) -> String {
    format!(
        "{}={token}; Path=/coord-chat/; Max-Age={}; Secure; HttpOnly; SameSite=Strict",
        browser::COOKIE,
        browser::COOKIE_MAX_AGE,
    )
}

pub(crate) async fn serve(
    state: &RuntimeState,
    host: &Host,
    request: HttpRequest<Incoming>,
) -> Response<AdminBody> {
    let route = request
        .uri()
        .path()
        .strip_prefix(PREFIX)
        .unwrap()
        .to_owned();
    if request.uri().authority().is_some() {
        return error(Status::BAD_REQUEST, "Expected a local browser route.");
    }
    let Ok(origin) = host.browser_origin() else {
        return error(
            Status::SERVICE_UNAVAILABLE,
            "Commander Tailnet publication is unavailable.",
        );
    };
    if request.method() == Method::GET {
        let asset = match route.as_str() {
            "" => (
                "text/html; charset=utf-8",
                include_bytes!("web/index.html").as_slice(),
            ),
            "task.js" => (
                "text/javascript; charset=utf-8",
                include_bytes!("web/task.js").as_slice(),
            ),
            "voice.js" => (
                "text/javascript; charset=utf-8",
                include_bytes!("web/voice.js").as_slice(),
            ),
            "task.css" => (
                "text/css; charset=utf-8",
                include_bytes!("web/task.css").as_slice(),
            ),
            _ => return error(Status::NOT_FOUND, "Page not found."),
        };
        return response(Status::OK, asset.0, Bytes::from_static(asset.1), None);
    }
    if request.method() != Method::POST || request.uri().query().is_some() {
        return error(Status::METHOD_NOT_ALLOWED, "Unsupported task request.");
    }
    let headers = request.headers();
    if headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(origin.as_str())
        || headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            != Some("application/json")
    {
        return error(
            Status::FORBIDDEN,
            "Open the paired Tailnet page to use Coord tasks.",
        );
    }
    let Ok((root, data)) = state.read().map(|runtime| {
        (
            runtime.config.native_config_dir.clone(),
            runtime.config.data_dir(),
        )
    }) else {
        return error(Status::SERVICE_UNAVAILABLE, "Coord is unavailable.");
    };
    let Some(root) = root else {
        return error(Status::SERVICE_UNAVAILABLE, "Coord is unavailable.");
    };
    let (session, renewed_cookie) = if route == "api/pair" {
        (None, None)
    } else {
        let (token, id) = match browser_session(headers, &data) {
            Ok(Some(session)) => session,
            Ok(None) => {
                return error(
                    Status::UNAUTHORIZED,
                    "Pair this browser from the owning host.",
                );
            }
            Err(_) => {
                return error(
                    Status::SERVICE_UNAVAILABLE,
                    "The host could not check your pairing. Try again.",
                );
            }
        };
        (
            Some((token.to_owned(), id)),
            (route == "api/rooms").then(|| pairing_cookie(token)),
        )
    };
    let limit = match route.as_str() {
        "api/change" => work::MAX_REQUEST_BYTES,
        "api/voice" => 16 * 1024,
        // A message that exceeds the broker's whole-envelope bound cannot be published.
        "api/message" => super::super::COLLABORATION_MAX_ENVELOPE_BYTES,
        _ => 4096,
    };
    let Ok(body) = Limited::new(request.into_body(), limit).collect().await else {
        return error(
            Status::PAYLOAD_TOO_LARGE,
            if route == "api/message" {
                "This message is too long to send. Your draft is still here. Send it in parts."
            } else {
                "This request is too large. Shorten the details and try again."
            },
        );
    };
    let Ok(body) = serde_json::from_slice::<Value>(&body.to_bytes()) else {
        return error(Status::BAD_REQUEST, "Invalid task request.");
    };
    if route == "api/pair" {
        let token = match browser::exchange(&data, body["invite"].as_str().unwrap_or_default()) {
            Ok(Some(token)) => token,
            Ok(None) => {
                return error(
                    Status::UNAUTHORIZED,
                    "Get a fresh one-time link from the owning host.",
                );
            }
            Err(_) => {
                return error(
                    Status::SERVICE_UNAVAILABLE,
                    "The host could not save the pairing. Reload this link to try again.",
                );
            }
        };
        return response(
            Status::OK,
            "application/json",
            Bytes::from_static(b"{}"),
            Some(&pairing_cookie(&token)),
        );
    }
    let waiting_history = route == "api/history" && body["wait"] == true;
    let result = if route == "api/voice" {
        voice::dispatch(
            &root,
            &data,
            &session.as_ref().expect("authenticated voice request").1,
            body,
        )
        .await
    } else {
        dispatch(state, root, &route, body).await
    };
    if waiting_history {
        let (token, id) = session.expect("authenticated history request");
        match browser::session_id(&data, &token) {
            Ok(Some(current)) if current == id => {}
            Ok(_) => {
                return error(
                    Status::UNAUTHORIZED,
                    "Pair this browser from the owning host.",
                );
            }
            Err(_) => {
                return error(
                    Status::SERVICE_UNAVAILABLE,
                    "The host could not check your pairing. Try again.",
                );
            }
        }
    }
    match result {
        Ok(value) => response(
            Status::OK,
            "application/json",
            Bytes::from(value.to_string()),
            renewed_cookie.as_deref(),
        ),
        Err(WorkError(status, message)) => error(
            Status::from_u16(status).unwrap_or(Status::INTERNAL_SERVER_ERROR),
            &message,
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadWork {
    room: String,
    work_id: String,
    version: i64,
}

const CHAT_PAGE: usize = 25;

async fn chat_history(
    coord: &crate::agent_api::coord::OperatorCoord,
    room: &str,
    body: &Value,
) -> Result<Value, WorkError> {
    let unavailable = || WorkError(503, "Room history is unavailable. Try again.".into());
    let before = body["before"].as_u64();
    let wait = body["wait"] == true && body["since"].is_u64();
    let (mut since, through, older) = if let Some(since) = body["since"].as_u64() {
        (since, None, None)
    } else {
        let (first, last) = coord
            .history_bounds(room)
            .await
            .map_err(|_| unavailable())?;
        let through = before.map_or(last, |end| last.min(end.saturating_sub(1)));
        let since = through.saturating_sub(CHAT_PAGE as u64);
        let older = (first > 0 && since >= first).then_some(since + 1);
        (since, Some(through), older)
    };
    let (_stop, cancel) = tokio::sync::watch::channel(false);
    let mut messages = Vec::new();
    loop {
        let page = coord
            .read(room, since, CHAT_PAGE, wait, cancel.clone())
            .await
            .map_err(|_| unavailable())?;
        messages.extend(
            page["messages"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|message| {
                    let sequence = message["sequence"].as_u64()?;
                    if through.is_some_and(|end| sequence > end) {
                        return None;
                    }
                    Some(
                        json!({"sequence": sequence, "sender_kind": message["sender_kind"],
                "sender_agent_name": message["sender_agent_name"], "body": message["body"]}),
                    )
                }),
        );
        let next = page["next_cursor"].as_u64().unwrap_or(since);
        let more = page["has_more"] == true && next > since;
        if through.is_none() || through.is_some_and(|end| next >= end) || !more {
            return Ok(
                json!({"messages": messages, "next_cursor": through.unwrap_or(next),
                "has_more": through.is_none() && more, "older": older}),
            );
        }
        since = next;
    }
}

async fn dispatch(
    state: &RuntimeState,
    root: PathBuf,
    route: &str,
    body: Value,
) -> Result<Value, WorkError> {
    let invalid = |message: &str| WorkError(400, message.into());
    let unavailable = || WorkError(503, "Coord is unavailable.".into());
    match route {
        "api/rooms" => tokio::task::spawn_blocking(move || {
            let conn = open(&root).map_err(|_| unavailable())?;
            let mut query = conn.prepare("SELECT name FROM rooms ORDER BY name")?;
            let names = query
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(json!(names))
        })
        .await
        .map_err(|_| unavailable())?,
        "api/room" => {
            let room = body["room"]
                .as_str()
                .ok_or_else(|| invalid("Select a room."))?;
            let view = crate::agent_api::coord::operator_state(state, room)
                .await
                .map_err(|error| {
                    if error.unavailable {
                        unavailable()
                    } else {
                        WorkError(404, "Room unavailable.".into())
                    }
                })?;
            let work = items(&view);
            let shortened = ["active_work", "completed_work", "cancelled_work"]
                .iter()
                .any(|k| view[*k]["truncated"] == true);
            let roster = if view["bounds"]["members"]["truncated"] == true {
                crate::agent_api::coord::operator_task_members(state, room)
                    .await
                    .map_err(|_| unavailable())?
                    .into_iter()
                    .map(|(id, name)| super::Member { id, name })
                    .collect()
            } else {
                members(&view)
            };
            Ok(json!({"members":roster,"work":work,"work_list_truncated":shortened}))
        }
        "api/work-list" => {
            let room = body["room"]
                .as_str()
                .ok_or_else(|| invalid("Select a room."))?
                .to_owned();
            let after = body["after"].as_str().unwrap_or_default().to_owned();
            let policy = state.read().map_err(|_| unavailable())?.policy.clone();
            tokio::task::spawn_blocking(move || {
                let mut conn = open(&root).map_err(|_| unavailable())?;
                let page = work::list_with_policy(
                    &mut conn,
                    &room,
                    Actor::Operator,
                    &after,
                    50,
                    None,
                    policy.as_deref(),
                )?;
                let items: Vec<_> = page["items"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|item| item["check"].is_null() && item["challenge"].is_null())
                    .map(|item| {
                        json!({"work_id": item["work_id"], "version": item["version"],
                        "title": item["title"], "state": item["state"],
                        "short_result": item["short_result"],
                        "created_at": item["created_at"],
                        "claimed_at": item["claimed_at"],
                        "updated_at": item["updated_at"],
                        "output": item["output"]})
                    })
                    .collect();
                Ok(json!({"work": items, "next_after": page["next_after"]}))
            })
            .await
            .map_err(|_| unavailable())?
        }
        "api/work" => {
            let selected: ReadWork = serde_json::from_value(body)
                .map_err(|_| invalid("Select Work from the displayed list."))?;
            let policy = state.read().map_err(|_| unavailable())?.policy.clone();
            tokio::task::spawn_blocking(move || {
                let mut conn = open(&root).map_err(|_| unavailable())?;
                let work = work::read_with_policy(&mut conn, &selected.room, Actor::Operator,
                    &selected.work_id, policy.as_deref())?;
                if work["version"].as_i64() != Some(selected.version) {
                    return Err(WorkError(409, format!("Work {} changed. Refresh and review it again.", selected.work_id)));
                }
                let selection = Selection::from_work(&work)?;
                Ok(json!({"selection":selection, "title":work["title"], "claim_agent_id":work["claim_agent_id"],
                    "assignee":work["assignee"], "target":work["target_ref"],
                    "summary":work["output"]["summary"].as_str().or(work["short_result"].as_str()),
                    "producer":work["output"]["producer"], "outcome":work["output"]["execution_outcome"],
                    "evidence_refs":work["output"]["evidence_refs"],
                    "artifact":work["output"]["artifact_base64"],
                    "selected_context":work["selected_context"]["record"],
                    "acceptance_status":work["acceptance_status"], "can_decide":work["output"].is_object()
                        && work["acceptance_requirements"]["deciders"].as_array().is_some_and(|items|
                            items.iter().any(|p| p["kind"] == "operator" && p["id"] == "operator"))}))
            }).await.map_err(|_| unavailable())?
        }
        "api/history" | "api/message" => {
            use crate::agent_api::coord::OperatorCoord;
            let name = body["room"]
                .as_str()
                .ok_or_else(|| invalid("Select a room."))?;
            let coord = OperatorCoord::from_runtime(state).map_err(|_| unavailable())?;
            if route == "api/message" {
                let message = body["text"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| invalid("Enter a chat message."))?;
                return coord
                    .send(name, message, "text/plain", json!("room"))
                    .await
                    .map_err(|error| {
                        let message = error.to_string();
                        if matches!(message.as_str(), "body too large" | "serialized message exceeds the broker or room ceiling") {
                            return WorkError(413, "This room could not store the full message. Your draft is still here. Send it in parts.".into());
                        }
                        WorkError(
                            if error.unknown || error.unavailable {
                                503
                            } else {
                                400
                            },
                            message,
                        )
                    });
            }
            chat_history(&coord, name, &body).await
        }
        "api/change" => {
            let request: Request =
                serde_json::from_value(body).map_err(|_| invalid("Invalid task operation."))?;
            let result = work::automatic::mutate(
                state,
                &root,
                &request.room,
                Actor::Operator,
                request.mutation()?,
                Some(&request.operation_id),
                None,
            )
            .await.map_err(|WorkError(status, message)| {
                let message = match message.as_str() {
                    "review record exceeds 32768 serialized UTF-8 bytes" =>
                        "These details are too long to save with the task. Keep the main instructions here and add a reference to the full details.".into(),
                    "summary/reason must contain 1..1024 UTF-8 bytes; evidence_refs at most 16 strings of 1024 bytes each" =>
                        "Enter a short reason for this decision. Your draft is still here.".into(),
                    _ => message,
                };
                WorkError(status, message)
            })?;
            Ok(
                json!({"work_id":result["work"]["work_id"],"version":result["work"]["version"],
                "operation_id":result["operation_id"]}),
            )
        }
        _ => Err(WorkError(404, "Task request not found.".into())),
    }
}
