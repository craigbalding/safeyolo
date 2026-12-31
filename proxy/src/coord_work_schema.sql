-- Current native work projections and immutable versions. No lease worker.
CREATE TABLE IF NOT EXISTS coord_work_revisions (
    work_id TEXT NOT NULL,
    room_id TEXT NOT NULL REFERENCES rooms(room_id),
    version INTEGER NOT NULL CHECK(version > 0),
    document_json TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    actor_kind TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY(work_id, version)
);
CREATE TABLE IF NOT EXISTS coord_work (
    work_id TEXT PRIMARY KEY,
    room_id TEXT NOT NULL REFERENCES rooms(room_id),
    version INTEGER NOT NULL CHECK(version > 0),
    state TEXT NOT NULL CHECK(state IN ('open','claimed','done','cancelled')),
    document_json TEXT NOT NULL,
    FOREIGN KEY(work_id, version) REFERENCES coord_work_revisions(work_id, version)
        DEFERRABLE INITIALLY DEFERRED
);
CREATE INDEX IF NOT EXISTS coord_work_room ON coord_work(room_id, work_id);
CREATE INDEX IF NOT EXISTS coord_work_room_state_id ON coord_work(room_id, state, work_id);
-- A status section holds active Work in durable-ID order, or one terminal
-- state ordered by its recorded update time and then ID.
CREATE INDEX IF NOT EXISTS coord_work_status_page ON coord_work(
    room_id, CASE WHEN state IN ('open','claimed') THEN 'active' ELSE state END,
    CASE WHEN state IN ('done','cancelled') THEN json_extract(document_json,'$.updated_at') ELSE 0 END DESC,
    work_id
);
-- Attestation bodies live in the immutable work revision. This index permits
-- bounded evidence reads and exact counts without duplicating canonical prose.
CREATE TABLE IF NOT EXISTS coord_work_attestations (
    attestation_id TEXT PRIMARY KEY,
    work_id TEXT NOT NULL,
    room_id TEXT NOT NULL REFERENCES rooms(room_id),
    work_version INTEGER NOT NULL,
    target_generation INTEGER NOT NULL CHECK(target_generation > 0),
    kind TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK(verdict IN ('approve','reject','abstain')),
    FOREIGN KEY(work_id, work_version) REFERENCES coord_work_revisions(work_id, version)
        DEFERRABLE INITIALLY DEFERRED
);
CREATE INDEX IF NOT EXISTS coord_work_attestations_target
    ON coord_work_attestations(room_id, work_id, target_generation);
CREATE TRIGGER IF NOT EXISTS coord_work_attestations_immutable_update
BEFORE UPDATE ON coord_work_attestations
BEGIN SELECT RAISE(ABORT, 'coord work attestations are immutable'); END;
CREATE TRIGGER IF NOT EXISTS coord_work_attestations_immutable_delete
BEFORE DELETE ON coord_work_attestations
BEGIN SELECT RAISE(ABORT, 'coord work attestations are immutable'); END;
CREATE TRIGGER IF NOT EXISTS coord_work_revisions_immutable_update
BEFORE UPDATE ON coord_work_revisions
BEGIN SELECT RAISE(ABORT, 'coord work revisions are immutable'); END;
CREATE TRIGGER IF NOT EXISTS coord_work_revisions_immutable_delete
BEFORE DELETE ON coord_work_revisions
BEGIN SELECT RAISE(ABORT, 'coord work revisions are immutable'); END;

-- Lookups select the latest retained version across principals by invocation ID.
CREATE INDEX IF NOT EXISTS coord_prerequisite_operation ON coord_operations(operation_type, operation_id)
WHERE operation_type='coord.work.prerequisite';

-- Durable monotonic Work revision sequence for host/operator watchers.
-- INTEGER PRIMARY KEY AUTOINCREMENT guarantees VACUUM never renumbers cursors.
CREATE TABLE IF NOT EXISTS coord_work_watch_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    room_id TEXT NOT NULL REFERENCES rooms(room_id),
    work_id TEXT NOT NULL,
    version INTEGER NOT NULL CHECK(version > 0),
    state TEXT NOT NULL CHECK(state IN ('open','claimed','done','cancelled')),
    operation_type TEXT NOT NULL,
    actor_kind TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE(work_id, version),
    FOREIGN KEY(work_id, version) REFERENCES coord_work_revisions(work_id, version)
        DEFERRABLE INITIALLY DEFERRED
);
CREATE INDEX IF NOT EXISTS coord_work_watch_events_room_seq
    ON coord_work_watch_events(room_id, seq);
CREATE INDEX IF NOT EXISTS coord_work_watch_events_room_work_seq
    ON coord_work_watch_events(room_id, work_id, seq);
CREATE TRIGGER IF NOT EXISTS coord_work_watch_events_immutable_update
BEFORE UPDATE ON coord_work_watch_events
BEGIN SELECT RAISE(ABORT, 'coord work watch events are immutable'); END;
CREATE TRIGGER IF NOT EXISTS coord_work_watch_events_immutable_delete
BEFORE DELETE ON coord_work_watch_events
BEGIN SELECT RAISE(ABORT, 'coord work watch events are immutable'); END;
