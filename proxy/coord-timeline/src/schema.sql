-- Optional first participant access, separate from Work and delivery attention.
CREATE TABLE IF NOT EXISTS coord_work_access (
    action_key TEXT PRIMARY KEY,
    room_id TEXT NOT NULL REFERENCES rooms(room_id),
    work_id TEXT NOT NULL REFERENCES coord_work(work_id),
    participant_json TEXT NOT NULL,
    action_json TEXT NOT NULL,
    work_version INTEGER NOT NULL,
    observed_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS coord_work_access_work ON coord_work_access(room_id, work_id);
CREATE TRIGGER IF NOT EXISTS coord_work_access_immutable_update
BEFORE UPDATE ON coord_work_access BEGIN SELECT RAISE(ABORT, 'work access is immutable'); END;
CREATE TRIGGER IF NOT EXISTS coord_work_access_immutable_delete
BEFORE DELETE ON coord_work_access BEGIN SELECT RAISE(ABORT, 'work access is immutable'); END;

-- Optional structured wrapper reports. These never change Work or attention.
-- One shared invocation can refer to several independently authorized actions.
CREATE TABLE IF NOT EXISTS coord_work_supervisor (
    event_id TEXT PRIMARY KEY,
    invocation_id TEXT,
    room_id TEXT NOT NULL REFERENCES rooms(room_id),
    work_id TEXT NOT NULL REFERENCES coord_work(work_id),
    action_key TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    observed_at INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    document_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS coord_work_supervisor_work ON coord_work_supervisor(room_id, work_id, received_at);
CREATE INDEX IF NOT EXISTS coord_work_supervisor_invocation ON coord_work_supervisor(room_id, actor_id, invocation_id);
CREATE TRIGGER IF NOT EXISTS coord_work_supervisor_immutable_update
BEFORE UPDATE ON coord_work_supervisor BEGIN SELECT RAISE(ABORT, 'supervisor observation is immutable'); END;
CREATE TRIGGER IF NOT EXISTS coord_work_supervisor_immutable_delete
BEFORE DELETE ON coord_work_supervisor BEGIN SELECT RAISE(ABORT, 'supervisor observation is immutable'); END;

-- Sparse subject and receipt keys keep a single timeline independent of other
-- Work in the room. Index only documents which contribute to these joins.
CREATE INDEX IF NOT EXISTS coord_work_check_root
ON coord_work(json_extract(document_json,'$.check.subject.root_work_id'),room_id)
WHERE json_extract(document_json,'$.check.subject.root_work_id') IS NOT NULL;
CREATE INDEX IF NOT EXISTS coord_work_challenge_root
ON coord_work(json_extract(document_json,'$.challenge.subject.root_work_id'),room_id)
WHERE json_extract(document_json,'$.challenge.subject.root_work_id') IS NOT NULL;
CREATE INDEX IF NOT EXISTS coord_work_receipt_action
ON coord_operations(CAST(json_extract(outcome_json,'$.action.work_id') AS TEXT),created_at)
WHERE operation_type='coord.work.receive_action';
CREATE INDEX IF NOT EXISTS coord_work_origin_operation
ON coord_operations(principal_kind,principal_id,operation_id);

-- Only capacity decisions from the protected host can explain a blocker.
CREATE INDEX IF NOT EXISTS coord_work_supervisor_decision
ON coord_work_supervisor(room_id,action_key,observed_at DESC)
WHERE json_extract(document_json,'$.origin')='protected_host_supervisor'
  AND json_extract(document_json,'$.kind')='checkpoint_capacity';
