use super::*;
use crate::coord_rooms::{
    records,
    work::{Actor, WorkError},
};

pub(super) async fn respond(
    request: Request<'_>,
    client: &CoordClient,
    room: &str,
    principal: &str,
    payload: Option<&[u8]>,
) -> Outcome<'static> {
    if request.method != "POST" {
        return response(
            405,
            json!({"error":"records requires POST with an explicit action"}),
        );
    }
    let parsed = match payload
        .and_then(|body| serde_json::from_slice::<records::Request>(body).ok())
    {
        Some(parsed) => parsed,
        None => {
            return response(
                400,
                json!({"error":"invalid record request; supply an explicit supported action and operands"}),
            );
        }
    };
    let caller = client.clone();
    let room = room.to_owned();
    let principal = principal.to_owned();
    let result = tokio::task::spawn_blocking(move || {
        caller
            .bound_current()
            .map_err(|_| WorkError(403, "requester run changed".into()))?;
        let mut conn = open_db(&caller.owner.data_dir.join("v0.db"), true)
            .map_err(|_| WorkError(503, "record store unavailable".into()))?;
        let actor = caller
            .remote
            .as_ref()
            .map_or(Actor::Agent(&principal), Actor::Remote);
        records::execute(&mut conn, &room, actor, parsed)
    })
    .await;
    match result {
        Ok(Ok(value)) => response(200, value),
        Ok(Err(error)) => response(error.0, json!({"error":error.1})),
        Err(_) => response(503, json!({"error":"record store unavailable"})),
    }
}
