use super::{Error, ErrorKind, FlowStore, Result};
use rusqlite::{OptionalExtension, params};

mod codec;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredMessage {
    pub timestamp_us: i64,
    pub from_client: bool,
    pub is_text: bool,
    pub complete: bool,
    pub payload: Vec<u8>,
}

pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS websocket_blocks (
        flow_id INTEGER NOT NULL REFERENCES flows(id) ON DELETE CASCADE,
        first_seq INTEGER NOT NULL CHECK(first_seq >= 0),
        message_count INTEGER NOT NULL CHECK(message_count BETWEEN 1 AND 1024),
        data BLOB NOT NULL,
        PRIMARY KEY(flow_id, first_seq)
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS websocket_usage (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        encoded_bytes INTEGER NOT NULL CHECK(encoded_bytes>=0)
    );
    INSERT INTO websocket_usage(singleton,encoded_bytes)
    SELECT 1,(SELECT COALESCE(SUM(length(data)),0) FROM websocket_blocks)
    WHERE NOT EXISTS (SELECT 1 FROM websocket_usage WHERE singleton=1);
    CREATE TRIGGER IF NOT EXISTS websocket_charge AFTER INSERT ON websocket_blocks
    BEGIN
        UPDATE websocket_usage SET encoded_bytes=encoded_bytes+length(NEW.data) WHERE singleton=1;
    END;
    CREATE TRIGGER IF NOT EXISTS websocket_release AFTER DELETE ON websocket_blocks
    BEGIN
        UPDATE websocket_usage SET encoded_bytes=encoded_bytes-length(OLD.data) WHERE singleton=1;
    END;
    CREATE TRIGGER IF NOT EXISTS websocket_resize AFTER UPDATE OF data ON websocket_blocks
    BEGIN
        UPDATE websocket_usage SET encoded_bytes=encoded_bytes+length(NEW.data)-length(OLD.data) WHERE singleton=1;
    END;";

fn encoded_bytes(connection: &rusqlite::Connection) -> Result<u64> {
    u64::try_from(connection.query_row(
        "SELECT encoded_bytes FROM websocket_usage WHERE singleton=1",
        [],
        |row| row.get::<_, i64>(0),
    )?)
    .map_err(|_| Error(ErrorKind::Integrity))
}

impl FlowStore {
    /// Instance-wide BLOB usage and optional limit. Excludes SQLite pages, WAL and SHM.
    pub fn websocket_usage(&self) -> Result<(u64, Option<u64>)> {
        let connection = self.lock()?;
        Ok((
            encoded_bytes(&connection)?,
            self.settings.max_websocket_store_bytes,
        ))
    }

    /// Commit one immutable batch for an existing upgrade. Sequence numbers are
    /// zero-based per flow. Concurrent or replayed appends cannot overlap.
    pub fn append_ws_block(
        &self,
        flow_id: i64,
        owner: &str,
        first_seq: i64,
        messages: &[StoredMessage],
    ) -> Result<()> {
        if flow_id <= 0 || first_seq < 0 || messages.is_empty() || owner.is_empty() {
            return Err(Error(ErrorKind::Value));
        }
        let count = i64::try_from(messages.len()).map_err(|_| Error(ErrorKind::Overflow))?;
        first_seq
            .checked_add(count)
            .ok_or(Error(ErrorKind::Overflow))?;
        let encoded = codec::encode(messages).map_err(|_| Error(ErrorKind::Value))?;
        // Serialize the budget check with the insert across independent SQLite
        // connections. Unlimited stores retain the single-statement fast path.
        let insert = |db: &rusqlite::Connection| -> Result<()> {
            let inserted = db.execute(
                "INSERT INTO websocket_blocks(flow_id,first_seq,message_count,data)
             SELECT id,?3,?4,?5 FROM flows
             WHERE id=?1 AND evidence_owner=?2 AND is_websocket=1 AND status_code=101
             AND ?3=COALESCE((SELECT first_seq+message_count FROM websocket_blocks
                             WHERE flow_id=?1 ORDER BY first_seq DESC LIMIT 1),0)",
                params![flow_id, owner, first_seq, count, encoded],
            )?;
            if inserted != 1 {
                return Err(Error(ErrorKind::Value));
            }
            Ok(())
        };
        let mut connection = self.lock()?;
        if let Some(limit) = self.settings.max_websocket_store_bytes {
            let tx =
                connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            if encoded.len() as u64 > limit.saturating_sub(encoded_bytes(&tx)?) {
                return Err(Error(ErrorKind::WebSocketBudget));
            }
            insert(&tx)?;
            tx.commit()?;
            Ok(())
        } else {
            insert(&connection)
        }
    }

    /// Return the bounded block containing seq and its starting sequence.
    /// Missing and out-of-scope records are indistinguishable. Callers must
    /// obtain the owner from trusted state and authorize access separately.
    pub fn read_ws_block(
        &self,
        flow_id: i64,
        owner: &str,
        seq: i64,
    ) -> Result<Option<(i64, Vec<StoredMessage>)>> {
        if flow_id <= 0 || seq < 0 || owner.is_empty() {
            return Err(Error(ErrorKind::Value));
        }
        let raw = self
            .lock()?
            .query_row(
                "SELECT first_seq,message_count,data FROM websocket_blocks
             WHERE flow_id=?1 AND first_seq<=?3
             AND EXISTS (SELECT 1 FROM flows WHERE id=?1 AND evidence_owner=?2
                         AND is_websocket=1 AND status_code=101)
             ORDER BY first_seq DESC LIMIT 1",
                params![flow_id, owner, seq],
                |r| {
                    let first = r.get::<_, i64>(0)?;
                    let count = r.get::<_, i64>(1)?;
                    if seq - first >= count {
                        return Ok(None);
                    }
                    let data = r.get_ref(2)?.as_blob()?;
                    if data.len() > codec::MAX_WIRE {
                        return Err(rusqlite::Error::InvalidQuery);
                    }
                    Ok(Some((first, count, data.to_vec())))
                },
            )
            .optional()?
            .flatten();
        let Some((first, count, data)) = raw else {
            return Ok(None);
        };
        let messages = codec::decode(&data).map_err(|_| Error(ErrorKind::Integrity))?;
        if messages.len() as i64 != count {
            return Err(Error(ErrorKind::Integrity));
        }
        Ok(Some((first, messages)))
    }
}
