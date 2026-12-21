//! Operator proposal access through the existing canonical reader.
use crate::{Error, agent_api::coord::OperatorCoord};
pub use safeyolo_coord_client::factory_proposals::{HELP, run_agent};
use serde_json::Value;
use std::{ffi::OsString, path::Path};
struct History(OperatorCoord);
impl safeyolo_coord_client::factory_proposals::RoomHistory for History {
    fn page<'a>(
        &'a self,
        room: &'a str,
        since: u64,
        limit: usize,
    ) -> futures_util::future::BoxFuture<'a, Result<Value, Error>> {
        Box::pin(async move {
            let (_cancel, rx) = tokio::sync::watch::channel(false);
            Ok(self.0.read(room, since, limit, false, rx).await?)
        })
    }
}
pub async fn run_operator(config: &Path, args: &[OsString]) -> Result<(), Error> {
    let Some(command) = safeyolo_coord_client::factory_proposals::parse(args)? else {
        return Ok(());
    };
    let path = crate::native_config::read(config)?
        .data_dir
        .ok_or("data directory is missing")?
        .join("coord/factory-proposals.json");
    let reader = if command.needs_history() {
        Some(History(OperatorCoord::open(config)?))
    } else {
        None
    };
    let result = command
        .execute(
            reader
                .as_ref()
                .map(|r| r as &dyn safeyolo_coord_client::factory_proposals::RoomHistory),
            path,
        )
        .await;
    if let Some(reader) = reader {
        reader.0.shutdown().await;
    }
    crate::operator_output::coord(&result?)?;
    Ok(())
}
