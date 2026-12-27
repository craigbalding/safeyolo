//! Signaling bridge to the owned voice process. Only SDP and an ephemeral
//! call lease cross the local socket. The worker has no Coord authority.
use std::path::Path;

use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};

use super::{Actor, WorkError, open, work};

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Voice {
    Offer { room: String, sdp: String },
    Renew { room: String, call: String },
    Close { room: String, call: String },
}

pub(super) async fn dispatch(
    root: &Path,
    data: &Path,
    session: &str,
    body: Value,
) -> Result<Value, WorkError> {
    let invalid = || WorkError(400, "Invalid voice request.".into());
    let request = serde_json::from_value::<Voice>(body).map_err(|_| invalid())?;
    let (room, action, field, value) = match &request {
        Voice::Offer { room, sdp } if !sdp.is_empty() && sdp.len() <= 12 * 1024 => {
            (room, "offer", "sdp", sdp)
        }
        Voice::Renew { room, call } if uuid::Uuid::parse_str(call).is_ok() => {
            (room, "renew", "call", call)
        }
        Voice::Close { room, call } if uuid::Uuid::parse_str(call).is_ok() => {
            (room, "close", "call", call)
        }
        _ => return Err(invalid()),
    };
    let room_id = {
        let conn = open(root).map_err(|_| WorkError(503, "Coord is unavailable.".into()))?;
        work::authorize_with_policy(&conn, room, Actor::Operator, false, None)?
    };
    let unavailable = || WorkError(503, "The owning host's voice worker is unavailable.".into());
    let reply = tokio::time::timeout(std::time::Duration::from_secs(12), async {
        let mut connection =
            tokio::net::UnixStream::connect(data.join("coord-voice/voice.sock")).await?;
        let mut request = json!({"owner":session,"room":room_id,"action":action});
        request[field] = json!(value);
        let mut bytes = serde_json::to_vec(&request)?;
        bytes.push(b'\n');
        connection.write_all(&bytes).await?;
        let mut input = BufReader::new(connection.take(24 * 1024));
        let mut response = Vec::new();
        input.read_until(b'\n', &mut response).await?;
        Ok::<Value, crate::Error>(serde_json::from_slice(&response)?)
    })
    .await
    .map_err(|_| unavailable())?
    .map_err(|_| unavailable())?;
    if let Some(message) = reply["error"].as_str() {
        return Err(WorkError(409, message.into()));
    }
    Ok(reply)
}
