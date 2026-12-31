//! Opt-in blocking Work watcher for host/operator Admin API consumers.
//!
//! Served only on the operator Admin API (never on Commander's `events_only`
//! listener and never multiplexed into `/admin/events`).

use std::collections::BTreeSet;
use std::time::Duration;

use hyper::{Method, Request, StatusCode};
use serde_json::json;
use tokio::sync::{broadcast, watch};

use super::{Error, Outcome, response, services, unsupported};

const MAX_TIMEOUT_SECONDS: f64 = 60.0;
const DEFAULT_TIMEOUT_SECONDS: f64 = 30.0;
const DEFAULT_LIMIT: usize = 50;
const MAX_LIMIT: usize = 200;
const RECHECK_INTERVAL: Duration = Duration::from_millis(250);

enum SinceParam {
    Cursor(i64),
    Latest,
}

struct WaitParams {
    since: SinceParam,
    timeout: Duration,
    limit: usize,
    work_id: Option<String>,
}

fn parse_query(query: Option<&str>) -> Result<WaitParams, (StatusCode, &'static str)> {
    let mut since = SinceParam::Cursor(0);
    let mut timeout_seconds = DEFAULT_TIMEOUT_SECONDS;
    let mut limit = DEFAULT_LIMIT;
    let mut work_id: Option<String> = None;
    let mut seen = BTreeSet::new();

    if let Some(raw) = query
        && !raw.is_empty()
    {
        for pair in raw.split('&') {
            if pair.is_empty() {
                continue;
            }
            let Some((key, value)) = pair.split_once('=') else {
                return Err((StatusCode::BAD_REQUEST, "invalid query parameter"));
            };
            if !seen.insert(key) {
                return Err((StatusCode::BAD_REQUEST, "duplicate query parameter"));
            }
            let decoded = services::decode_name(value)
                .map_err(|_| (StatusCode::BAD_REQUEST, "invalid percent-encoding in query"))?;
            match key {
                "since" => {
                    if decoded == "latest" {
                        since = SinceParam::Latest;
                    } else {
                        if decoded.is_empty() || !decoded.bytes().all(|b| b.is_ascii_digit()) {
                            return Err((
                                StatusCode::BAD_REQUEST,
                                "since must be a non-negative integer or 'latest'",
                            ));
                        }
                        let parsed = decoded.parse::<i64>().map_err(|_| {
                            (
                                StatusCode::BAD_REQUEST,
                                "since must be a non-negative integer or 'latest'",
                            )
                        })?;
                        since = SinceParam::Cursor(parsed);
                    }
                }
                "timeout" => {
                    let parsed = decoded.parse::<f64>().map_err(|_| {
                        (
                            StatusCode::BAD_REQUEST,
                            "timeout must be a number between 0 and 60",
                        )
                    })?;
                    if !parsed.is_finite()
                        || parsed.is_sign_negative()
                        || parsed > MAX_TIMEOUT_SECONDS
                    {
                        return Err((
                            StatusCode::BAD_REQUEST,
                            "timeout must be a number between 0 and 60",
                        ));
                    }
                    timeout_seconds = parsed;
                }
                "limit" => {
                    let parsed = decoded.parse::<usize>().map_err(|_| {
                        (StatusCode::BAD_REQUEST, "limit must be between 1 and 200")
                    })?;
                    if !(1..=MAX_LIMIT).contains(&parsed) {
                        return Err((StatusCode::BAD_REQUEST, "limit must be between 1 and 200"));
                    }
                    limit = parsed;
                }
                "work_id" => {
                    if decoded.is_empty()
                        || decoded.len() > 256
                        || decoded.bytes().any(|b| b.is_ascii_control() || b == b' ')
                    {
                        return Err((StatusCode::BAD_REQUEST, "invalid work_id filter"));
                    }
                    work_id = Some(decoded);
                }
                _ => return Err((StatusCode::BAD_REQUEST, "unknown work wait query parameter")),
            }
        }
    }

    Ok(WaitParams {
        since,
        timeout: Duration::from_secs_f64(timeout_seconds),
        limit,
        work_id,
    })
}

fn is_shutting_down(shutdown: &Option<watch::Receiver<bool>>) -> bool {
    shutdown.as_ref().is_some_and(|rx| *rx.borrow())
}

async fn wait_shutdown(shutdown: &mut Option<watch::Receiver<bool>>) {
    match shutdown {
        Some(rx) => {
            if *rx.borrow() {
                return;
            }
            // Either `true` was sent or the shutdown sender dropped.
            while rx.changed().await.is_ok() {
                if *rx.borrow() {
                    return;
                }
            }
        }
        None => std::future::pending::<()>().await,
    }
}

async fn wait_for_room(rx: &mut broadcast::Receiver<String>, room_id: &str) {
    loop {
        match rx.recv().await {
            Ok(changed_room) if changed_room == room_id => return,
            Ok(_) => continue,
            Err(broadcast::error::RecvError::Lagged(_)) => return,
            Err(broadcast::error::RecvError::Closed) => {
                std::future::pending::<()>().await;
            }
        }
    }
}

fn drain_queued_wakes(rx: &mut broadcast::Receiver<String>) {
    loop {
        match rx.try_recv() {
            Ok(_) | Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
            Err(broadcast::error::TryRecvError::Empty | broadcast::error::TryRecvError::Closed) => {
                return;
            }
        }
    }
}

pub(super) async fn respond<B>(
    request: &Request<B>,
    encoded_room: &str,
    task_state: Option<&safeyolo_proxy::RuntimeState>,
    mut shutdown: Option<watch::Receiver<bool>>,
) -> Result<Outcome, Error> {
    if request.method() != Method::GET {
        return Ok(unsupported(request.method()));
    }
    let room = match services::decode_name(encoded_room) {
        Ok(room) => room,
        Err(_) => {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error": "invalid percent-encoding in room"}),
            ));
        }
    };
    let params = match parse_query(request.uri().query()) {
        Ok(params) => params,
        Err((status, message)) => return Ok(response(status, json!({"error": message}))),
    };
    let Some(state) = task_state else {
        return Ok(response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "work runtime unavailable"}),
        ));
    };
    let coord_owner = {
        let active = state.read().map_err(|_| Error::ServiceMutation)?;
        let Some(client) = safeyolo_coord_runtime::try_coord_client(&active) else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": "work runtime unavailable"}),
            ));
        };
        client.owner()
    };
    let Some(_permit) = coord_owner.try_acquire_work_watch() else {
        return Ok(response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "too many concurrent coord work watchers"}),
        ));
    };
    let db_path = coord_owner.work_store_path();

    // Subscribe BEFORE any SQLite snapshot so commits racing the initial read
    // are buffered in `wake_rx` rather than lost.
    let mut wake_rx = coord_owner.subscribe_work_watch();

    let since = match params.since {
        SinceParam::Cursor(cursor) => cursor,
        SinceParam::Latest => {
            let db_clone = db_path.clone();
            let room_clone = room.clone();
            let resolved = tokio::task::spawn_blocking(move || {
                let mut conn =
                    safeyolo_proxy::coord_rooms::open_read_only_db(&db_clone).map_err(|e| {
                        safeyolo_proxy::coord_rooms::work::WorkError(503, e.to_string())
                    })?;
                safeyolo_proxy::coord_rooms::work::watch::current_cursor(&mut conn, &room_clone)
            })
            .await;
            match resolved {
                Ok(Ok((room_id, frontier))) => {
                    if params.timeout.is_zero() {
                        return Ok(response(
                            StatusCode::OK,
                            json!({
                                "room_id": room_id,
                                "room_name": room,
                                "events": [],
                                "next_cursor": frontier,
                                "has_more": false,
                            }),
                        ));
                    }
                    frontier
                }
                Ok(Err(error)) => {
                    return Ok(response(
                        StatusCode::from_u16(error.0).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                        json!({"error": error.1}),
                    ));
                }
                Err(_) => {
                    return Ok(response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        json!({"error": "work watcher unavailable"}),
                    ));
                }
            }
        }
    };

    let deadline = tokio::time::Instant::now() + params.timeout;

    loop {
        if is_shutting_down(&shutdown) {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": "coord work watcher shutting down"}),
            ));
        }

        // Drain already-queued wakes BEFORE taking the SQLite read snapshot so
        // bursts of unrelated commits collapse into one snapshot read while
        // commits after the snapshot still enqueue a fresh wake.
        drain_queued_wakes(&mut wake_rx);

        let db_clone = db_path.clone();
        let room_clone = room.clone();
        let work_id_clone = params.work_id.clone();
        let limit = params.limit;
        let read = tokio::task::spawn_blocking(move || {
            let mut conn = safeyolo_proxy::coord_rooms::open_read_only_db(&db_clone)
                .map_err(|e| safeyolo_proxy::coord_rooms::work::WorkError(503, e.to_string()))?;
            safeyolo_proxy::coord_rooms::work::watch::read_page(
                &mut conn,
                &room_clone,
                since,
                limit,
                work_id_clone.as_deref(),
            )
        })
        .await;

        let page = match read {
            Ok(Ok(page)) => page,
            Ok(Err(error)) => {
                return Ok(response(
                    StatusCode::from_u16(error.0).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                    json!({"error": error.1}),
                ));
            }
            Err(_) => {
                return Ok(response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"error": "work watcher unavailable"}),
                ));
            }
        };

        if !page.events.is_empty() {
            return Ok(response(StatusCode::OK, page.into_json()));
        }

        let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            return Ok(response(StatusCode::OK, page.into_json()));
        };
        if remaining.is_zero() {
            return Ok(response(StatusCode::OK, page.into_json()));
        }

        let wait_for = remaining.min(RECHECK_INTERVAL);
        let room_id = page.room_id.clone();
        tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown) => {
                return Ok(response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"error": "coord work watcher shutting down"}),
                ));
            }
            _ = tokio::time::timeout(wait_for, wait_for_room(&mut wake_rx, &room_id)) => {}
        }
    }
}
