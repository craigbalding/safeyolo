//! Authenticated material signals use the owning room's transactional core.
use super::*;
use crate::coord_rooms::{
    signals::{self, Mutation, SignalError},
    work::Actor,
};

pub(super) async fn respond(
    request: Request<'_>,
    client: &CoordClient,
    room: &str,
    principal: &str,
    payload: Option<&[u8]>,
) -> Outcome<'static> {
    if !["GET", "POST"].contains(&request.method) {
        return response(
            405,
            json!({"error":"Method Not Allowed","allowed":["GET","POST"]}),
        );
    }
    let mutation = if request.method == "POST" {
        let Some(payload) = payload else {
            return response(400, json!({"error":"body required"}));
        };
        let Ok(Value::Object(mut document)) = serde_json::from_slice::<Value>(payload) else {
            return response(400, json!({"error":"JSON body must be an object"}));
        };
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
                    json!({"error":format!("invalid signal mutation: {error}")}),
                );
            }
        };
        Some((mutation, operation))
    } else {
        None
    };
    let fields = [
        "signal_id",
        "revision",
        "after",
        "limit",
        "state",
        "needs_operator",
    ]
    .map(|key| query_parameter(request.path_and_query, key));
    let [
        Ok(id),
        Ok(revision),
        Ok(after),
        Ok(limit),
        Ok(state),
        Ok(needs),
    ] = fields
    else {
        return response(400, json!({"error":"invalid signal query"}));
    };
    let revision = match revision.map(|r| r.parse::<i64>()).transpose() {
        Ok(value) if value.is_none_or(|r| r > 0) => value,
        _ => return response(400, json!({"error":"revision must be positive"})),
    };
    let limit = match limit.as_deref().unwrap_or("50").parse::<usize>() {
        Ok(value) => value,
        Err(_) => return response(400, json!({"error":"invalid signal page limit"})),
    };
    let needs = match needs.as_deref() {
        None | Some("false") => false,
        Some("true") => true,
        _ => return response(400, json!({"error":"needs_operator must be true or false"})),
    };
    let db = client.owner.data_dir.join("v0.db");
    let room = room.to_owned();
    let principal = principal.to_owned();
    let remote = client.remote.clone();
    let caller = client.clone();
    let result = tokio::task::spawn_blocking(move || {
        caller
            .bound_current()
            .map_err(|_| SignalError(403, "requester run changed".into()))?;
        let policy = caller
            .current_policy()
            .map_err(|_| SignalError(503, "signal policy unavailable".into()))?;
        let mut conn = open_db(&db, mutation.is_some())
            .map_err(|_| SignalError(503, "signal store unavailable".into()))?;
        let actor = remote
            .as_ref()
            .map_or(Actor::Agent(&principal), Actor::Remote);
        match mutation {
            Some((mutation, operation)) => signals::mutate_with_policy(
                &mut conn,
                &room,
                actor,
                mutation,
                operation.as_deref(),
                policy.as_deref(),
            ),
            None => match id {
                Some(id) => signals::read_with_policy(
                    &mut conn,
                    &room,
                    actor,
                    &id,
                    revision,
                    policy.as_deref(),
                ),
                None => signals::list_with_policy(
                    &mut conn,
                    &room,
                    actor,
                    after.as_deref().unwrap_or(""),
                    limit,
                    state.as_deref(),
                    needs,
                    policy.as_deref(),
                ),
            },
        }
    })
    .await;
    match result {
        Ok(Ok(value)) => response(200, value),
        Ok(Err(error)) => response(error.0, json!({"error":error.1})),
        Err(_) => response(503, json!({"error":"signal store unavailable"})),
    }
}

// The authenticated Admin listener is the operator boundary. It returns only
// metadata in lists; watch must fetch the requested immutable revision.
pub async fn operator_read(
    state: &crate::RuntimeState,
    id: Option<String>,
    revision: Option<i64>,
    after: String,
    limit: usize,
    room_id: Option<String>,
    include_total: bool,
) -> Result<Value, SignalError> {
    with_operator_store(state, move |tx| {
        if let Some(id) = id {
            let rev = revision
                .ok_or_else(|| SignalError(400, "an exact signal revision is required".into()))?;
            signals::revision(tx, room_id.as_deref(), &id, rev)
        } else {
            let mut page = signals::page(
                tx,
                room_id.as_deref(),
                &after,
                limit,
                Some("current"),
                true,
                signals::PageView::Metadata { include_total },
            )?;
            page["supports_revision_batch"] = true.into();
            Ok(page)
        }
    })
    .await
}

pub async fn with_operator_store(
    state: &crate::RuntimeState,
    read: impl FnOnce(&rusqlite::Connection) -> Result<Value, SignalError> + Send + 'static,
) -> Result<Value, SignalError> {
    let db = {
        let runtime = state
            .read()
            .map_err(|_| SignalError(503, "runtime unavailable".into()))?;
        crate::try_coord_client(&runtime)
            .ok_or_else(|| SignalError(503, "signal store unavailable".into()))?
            .owner
            .data_dir
            .join("v0.db")
    };
    tokio::task::spawn_blocking(move || {
        let mut conn =
            open_db(&db, false).map_err(|_| SignalError(503, "signal store unavailable".into()))?;
        let tx = conn.transaction()?;
        read(&tx)
    })
    .await
    .map_err(|_| SignalError(503, "signal store unavailable".into()))?
}

/// Host-only recovery reads canonical current revisions without a broker.
/// Stream rows into a digest; no signal prose enters the live control.
pub(crate) fn operator_fingerprint(client: &super::CoordClient) -> Result<[u8; 32], SignalError> {
    let db = client.owner.data_dir.join("v0.db");
    let conn =
        open_db(&db, false).map_err(|_| SignalError(503, "signal store unavailable".into()))?;
    // Immutable revisions retain a committed create/resolve cycle even when
    // neither host read saw it pending and no audit record was delivered.
    // Capture before the pending read so an overlapping commit stays due.
    let committed: i64 = conn.query_row(
        "SELECT coalesce(max(rowid),0) FROM coord_signal_revisions",
        [],
        |row| row.get(0),
    )?;
    let mut statement = conn.prepare("SELECT s.signal_id,s.revision,r.content_hash FROM coord_signals s JOIN coord_signal_revisions r ON s.signal_id=r.signal_id AND s.revision=r.revision WHERE s.state='current' AND s.needs_operator=1 ORDER BY s.signal_id")?;
    let mut rows = statement.query([])?;
    let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
    hash.update(&committed.to_be_bytes());
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let revision: i64 = row.get(1)?;
        let content: String = row.get(2)?;
        hash.update(id.as_bytes());
        hash.update(&revision.to_be_bytes());
        hash.update(content.as_bytes());
    }
    Ok(hash.finish().as_ref().try_into().expect("SHA256 size"))
}
