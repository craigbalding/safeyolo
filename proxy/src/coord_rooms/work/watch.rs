//! Durable cursor reads for host/operator Coord Work watchers.
//!
//! Reads execute inside a single SQLite read transaction so the room frontier
//! and the returned revision page share one MVCC snapshot. That guarantees a
//! filtered or paginated watcher never skips a concurrent commit.

use super::{Actor, MAX_PAGE, WorkError, authorize_with_policy};
use rusqlite::{Connection, TransactionBehavior, params};
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WatchEvent {
    pub cursor: i64,
    pub room_id: String,
    pub work_id: String,
    pub version: i64,
    pub state: String,
    pub operation_type: String,
    pub actor_kind: String,
    pub actor_id: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WatchPage {
    pub room_id: String,
    pub room_name: String,
    pub events: Vec<WatchEvent>,
    pub next_cursor: i64,
    pub has_more: bool,
}

impl WatchPage {
    pub fn into_json(self) -> Value {
        json!({
            "room_id": self.room_id,
            "room_name": self.room_name,
            "events": self.events,
            "next_cursor": self.next_cursor,
            "has_more": self.has_more,
        })
    }
}

/// Resolve a room and return its current durable watch frontier cursor.
pub fn current_cursor(conn: &mut Connection, room: &str) -> Result<(String, i64), WorkError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
    let room_id = authorize_with_policy(&tx, room, Actor::Operator, false, None)?;
    let frontier: i64 = tx.query_row(
        "SELECT COALESCE(MAX(seq), 0) FROM coord_work_watch_events WHERE room_id = ?1",
        [&room_id],
        |row| row.get(0),
    )?;
    tx.commit()?;
    Ok((room_id, frontier))
}

/// Read one bounded page of Work watch events strictly after `since`.
///
/// Both the room frontier (`MAX(seq)`) and the filtered event rows are queried
/// in one SQLite read snapshot. When `has_more` is false, `next_cursor`
/// advances to `since.max(frontier)` without ever skipping a concurrent commit
/// beyond `frontier`. When `has_more` is true, `next_cursor` is the cursor of
/// the last returned event so the next call resumes immediately after it.
pub fn read_page(
    conn: &mut Connection,
    room: &str,
    since: i64,
    limit: usize,
    work_id: Option<&str>,
) -> Result<WatchPage, WorkError> {
    if since < 0 {
        return Err(WorkError(
            400,
            "since must be a non-negative integer".into(),
        ));
    }
    if !(1..=MAX_PAGE).contains(&limit) {
        return Err(WorkError(
            400,
            format!("limit must be between 1 and {MAX_PAGE}"),
        ));
    }
    if let Some(id) = work_id
        && (id.is_empty()
            || id.len() > 256
            || id.bytes().any(|b| b.is_ascii_control() || b == b' '))
    {
        return Err(WorkError(400, "invalid work_id filter".into()));
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
    let room_id = authorize_with_policy(&tx, room, Actor::Operator, false, None)?;
    let frontier: i64 = tx.query_row(
        "SELECT COALESCE(MAX(seq), 0) FROM coord_work_watch_events WHERE room_id = ?1",
        [&room_id],
        |row| row.get(0),
    )?;
    let fetch_limit = (limit + 1) as i64;
    let mut events = if let Some(filter_id) = work_id {
        let mut stmt = tx.prepare(
            "SELECT seq, room_id, work_id, version, state, operation_type, actor_kind, actor_id, created_at
             FROM coord_work_watch_events
             WHERE room_id = ?1 AND work_id = ?2 AND seq > ?3 AND seq <= ?4
             ORDER BY seq ASC
             LIMIT ?5",
        )?;
        stmt.query_map(
            params![room_id, filter_id, since, frontier, fetch_limit],
            row_to_event,
        )?
        .collect::<Result<Vec<_>, _>>()?
    } else {
        let mut stmt = tx.prepare(
            "SELECT seq, room_id, work_id, version, state, operation_type, actor_kind, actor_id, created_at
             FROM coord_work_watch_events
             WHERE room_id = ?1 AND seq > ?2 AND seq <= ?3
             ORDER BY seq ASC
             LIMIT ?4",
        )?;
        stmt.query_map(params![room_id, since, frontier, fetch_limit], row_to_event)?
            .collect::<Result<Vec<_>, _>>()?
    };
    tx.commit()?;
    let has_more = events.len() > limit;
    if has_more {
        events.truncate(limit);
    }
    let next_cursor = if has_more {
        events.last().map(|event| event.cursor).unwrap_or(since)
    } else {
        since.max(frontier)
    };
    Ok(WatchPage {
        room_id,
        room_name: room.to_owned(),
        events,
        next_cursor,
        has_more,
    })
}

fn row_to_event(row: &rusqlite::Row<'_>) -> rusqlite::Result<WatchEvent> {
    Ok(WatchEvent {
        cursor: row.get(0)?,
        room_id: row.get(1)?,
        work_id: row.get(2)?,
        version: row.get(3)?,
        state: row.get(4)?,
        operation_type: row.get(5)?,
        actor_kind: row.get(6)?,
        actor_id: row.get(7)?,
        created_at: row.get(8)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coord_rooms::{self, work};
    use serde_json::json;
    use std::fs;

    fn setup_room() -> (tempfile::TempDir, Connection) {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        fs::create_dir_all(&data).unwrap();
        fs::write(dir.path().join("config.toml"), "").unwrap();
        fs::write(data.join("instance_id"), "sy-test-watch\n").unwrap();
        coord_rooms::bootstrap(dir.path()).unwrap();
        let conn = coord_rooms::open(dir.path()).unwrap();
        conn.execute(
            "INSERT INTO rooms(room_id, name, created_at) VALUES ('rm-backlog', 'backlog', 1000)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rooms(room_id, name, created_at) VALUES ('rm-other', 'other', 1000)",
            [],
        )
        .unwrap();
        (dir, conn)
    }

    fn create_work(conn: &mut Connection, room: &str, title: &str, op: &str) -> String {
        let mutation: work::Mutation =
            serde_json::from_value(json!({"action": "create", "title": title})).unwrap();
        let out = work::mutate(None, conn, room, Actor::Operator, mutation, Some(op)).unwrap();
        out["work"]["work_id"].as_str().unwrap().to_owned()
    }

    #[test]
    fn watch_pages_paginate_filter_and_survive_vacuum() {
        let (_dir, mut conn) = setup_room();
        let (room_id, initial) = current_cursor(&mut conn, "backlog").unwrap();
        assert_eq!(room_id, "rm-backlog");
        assert_eq!(initial, 0);

        let w1 = create_work(&mut conn, "backlog", "first", "op-1");
        let w2 = create_work(&mut conn, "backlog", "second", "op-2");
        let _other = create_work(&mut conn, "other", "other room", "op-other");

        // Cancel w1 to generate a second revision on w1.
        let cancel: work::Mutation = serde_json::from_value(json!({
            "action": "cancel",
            "work_id": w1,
            "expected_version": 1,
            "expected_generation": 0,
            "reason": "superseded"
        }))
        .unwrap();
        work::mutate(
            None,
            &mut conn,
            "backlog",
            Actor::Operator,
            cancel,
            Some("op-3"),
        )
        .unwrap();

        // Paginate backlog with limit=2.
        let p1 = read_page(&mut conn, "backlog", 0, 2, None).unwrap();
        assert_eq!(p1.room_id, "rm-backlog");
        assert_eq!(p1.events.len(), 2);
        assert!(p1.has_more);
        assert_eq!(p1.events[0].work_id, w1);
        assert_eq!(p1.events[0].version, 1);
        assert_eq!(p1.events[1].work_id, w2);
        assert_eq!(p1.events[1].version, 1);
        assert_eq!(p1.next_cursor, p1.events[1].cursor);

        let p2 = read_page(&mut conn, "backlog", p1.next_cursor, 2, None).unwrap();
        assert_eq!(p2.events.len(), 1);
        assert!(!p2.has_more);
        assert_eq!(p2.events[0].work_id, w1);
        assert_eq!(p2.events[0].version, 2);
        assert_eq!(p2.events[0].state, "cancelled");
        assert!(p2.next_cursor >= p2.events[0].cursor);

        // Filtered read for w1 returns only w1 revisions and advances next_cursor to frontier.
        let filtered = read_page(&mut conn, "backlog", 0, 10, Some(&w1)).unwrap();
        assert_eq!(filtered.events.len(), 2);
        assert!(!filtered.has_more);
        assert_eq!(filtered.next_cursor, p2.next_cursor);

        // Filtered read for w2 sees w2 v1 and advances cursor past w1 v2 (frontier).
        let filtered_w2 = read_page(&mut conn, "backlog", 0, 10, Some(&w2)).unwrap();
        assert_eq!(filtered_w2.events.len(), 1);
        assert_eq!(filtered_w2.events[0].work_id, w2);
        assert_eq!(filtered_w2.next_cursor, p2.next_cursor);

        // SQLite VACUUM must not renumber cursors or drop events.
        let before_cursors: Vec<i64> = read_page(&mut conn, "backlog", 0, 50, None)
            .unwrap()
            .events
            .into_iter()
            .map(|e| e.cursor)
            .collect();
        conn.execute_batch("VACUUM;").unwrap();
        let after_page = read_page(&mut conn, "backlog", 0, 50, None).unwrap();
        let after_cursors: Vec<i64> = after_page.events.iter().map(|e| e.cursor).collect();
        assert_eq!(before_cursors, after_cursors);

        // New event after VACUUM gets a strictly higher cursor.
        let w3 = create_work(&mut conn, "backlog", "post-vacuum", "op-4");
        let delta = read_page(&mut conn, "backlog", after_page.next_cursor, 50, None).unwrap();
        assert_eq!(delta.events.len(), 1);
        assert_eq!(delta.events[0].work_id, w3);
        assert!(delta.events[0].cursor > *after_cursors.last().unwrap());

        // Immutability triggers block UPDATE and DELETE.
        assert!(
            conn.execute(
                "UPDATE coord_work_watch_events SET state='open' WHERE seq=?1",
                [delta.events[0].cursor]
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "DELETE FROM coord_work_watch_events WHERE seq=?1",
                [delta.events[0].cursor]
            )
            .is_err()
        );
    }

    #[test]
    fn schema_14_upgrade_backfills_existing_work_revisions() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        fs::create_dir_all(&data).unwrap();
        fs::write(dir.path().join("config.toml"), "").unwrap();
        fs::write(data.join("instance_id"), "sy-test-upgrade\n").unwrap();
        coord_rooms::bootstrap(dir.path()).unwrap();

        // Create work, then simulate a pre-15 store without coord_work_watch_events.
        let mut conn = coord_rooms::open(dir.path()).unwrap();
        conn.execute(
            "INSERT INTO rooms(room_id, name, created_at) VALUES ('rm-upg', 'upg', 1000)",
            [],
        )
        .unwrap();
        let w1 = create_work(&mut conn, "upg", "legacy work", "op-legacy");
        conn.execute_batch(
            "DROP TRIGGER coord_work_watch_events_immutable_update;
             DROP TRIGGER coord_work_watch_events_immutable_delete;
             DROP TABLE coord_work_watch_events;
             PRAGMA user_version = 14;",
        )
        .unwrap();
        drop(conn);

        coord_rooms::bootstrap(dir.path()).unwrap();
        let mut upgraded = coord_rooms::open(dir.path()).unwrap();
        let page = read_page(&mut upgraded, "upg", 0, 50, None).unwrap();
        assert_eq!(page.events.len(), 1);
        assert_eq!(page.events[0].work_id, w1);
        assert_eq!(page.events[0].version, 1);
        assert_eq!(page.events[0].state, "open");
        assert_eq!(page.events[0].operation_type, "coord.work.create");
    }

    #[test]
    fn unknown_room_and_invalid_bounds_fail_closed() {
        let (_dir, mut conn) = setup_room();
        assert_eq!(
            read_page(&mut conn, "missing", 0, 10, None).unwrap_err().0,
            404
        );
        assert_eq!(
            read_page(&mut conn, "backlog", -1, 10, None).unwrap_err().0,
            400
        );
        assert_eq!(
            read_page(&mut conn, "backlog", 0, 0, None).unwrap_err().0,
            400
        );
        assert_eq!(
            read_page(&mut conn, "backlog", 0, 201, None).unwrap_err().0,
            400
        );
        assert_eq!(
            read_page(&mut conn, "backlog", 0, 10, Some(""))
                .unwrap_err()
                .0,
            400
        );
        assert_eq!(
            read_page(&mut conn, "backlog", 0, 10, Some("bad id"))
                .unwrap_err()
                .0,
            400
        );
    }

    #[test]
    fn since_ahead_of_frontier_preserves_cursor_and_returns_empty() {
        let (_dir, mut conn) = setup_room();
        let _w1 = create_work(&mut conn, "backlog", "first", "op-1");
        let page = read_page(&mut conn, "backlog", 99_999, 50, None).unwrap();
        assert!(page.events.is_empty());
        assert!(!page.has_more);
        assert_eq!(page.next_cursor, 99_999);
    }

    #[test]
    fn schema_14_upgrade_backfill_handles_colliding_operation_ids_accurately() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        fs::create_dir_all(&data).unwrap();
        fs::write(dir.path().join("config.toml"), "").unwrap();
        fs::write(data.join("instance_id"), "sy-test-upgrade-collision\n").unwrap();
        coord_rooms::bootstrap(dir.path()).unwrap();

        let mut conn = coord_rooms::open(dir.path()).unwrap();
        conn.execute(
            "INSERT INTO rooms(room_id, name, created_at) VALUES ('rm-col', 'col', 1000)",
            [],
        )
        .unwrap();
        // Use the SAME operation_id across different operation_types (brief.set,
        // work.create, and work.cancel) — valid because operation_history's PK is
        // (actor_kind, actor_id, operation_type, operation_id).
        let w1 = create_work(&mut conn, "col", "collision work", "op-shared");
        let cancel: work::Mutation = serde_json::from_value(json!({
            "action": "cancel",
            "work_id": w1,
            "expected_version": 1,
            "expected_generation": 0,
            "reason": "done"
        }))
        .unwrap();
        work::mutate(
            None,
            &mut conn,
            "col",
            Actor::Operator,
            cancel,
            Some("op-shared"),
        )
        .unwrap();
        conn.execute(
            "INSERT INTO coord_operations(principal_kind, principal_id, operation_type, operation_id, request_hash, outcome_kind, outcome_json, created_at)
             VALUES ('operator', 'operator', 'coord.brief.set', 'op-shared', 'hash', 'ok', '{\"brief\":true}', 999)",
            [],
        )
        .unwrap();

        conn.execute_batch(
            "DROP TRIGGER coord_work_watch_events_immutable_update;
             DROP TRIGGER coord_work_watch_events_immutable_delete;
             DROP TABLE coord_work_watch_events;
             PRAGMA user_version = 14;",
        )
        .unwrap();
        drop(conn);

        coord_rooms::bootstrap(dir.path()).unwrap();
        let mut upgraded = coord_rooms::open(dir.path()).unwrap();
        let page = read_page(&mut upgraded, "col", 0, 50, None).unwrap();
        assert_eq!(page.events.len(), 2);
        assert_eq!(page.events[0].work_id, w1);
        assert_eq!(page.events[0].version, 1);
        assert_eq!(page.events[0].state, "open");
        assert_eq!(page.events[0].operation_type, "coord.work.create");
        assert_eq!(page.events[1].work_id, w1);
        assert_eq!(page.events[1].version, 2);
        assert_eq!(page.events[1].state, "cancelled");
        assert_eq!(page.events[1].operation_type, "coord.work.cancel");
    }
}
