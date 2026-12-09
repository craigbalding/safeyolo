-- Exact sets and acquisition receipts are canonical. Nodes/edges are projections.
CREATE TABLE IF NOT EXISTS record_sets (
    owner TEXT NOT NULL,
    digest TEXT NOT NULL,
    bytes BLOB NOT NULL,
    PRIMARY KEY(owner,digest)
);
CREATE TABLE IF NOT EXISTS record_acquisitions (
    sequence INTEGER PRIMARY KEY,
    receipt_id TEXT NOT NULL UNIQUE,
    owner TEXT NOT NULL,
    digest TEXT NOT NULL,
    document TEXT NOT NULL,
    FOREIGN KEY(owner,digest) REFERENCES record_sets(owner,digest)
);
CREATE INDEX IF NOT EXISTS record_acquisitions_set ON record_acquisitions(owner,digest,sequence);
CREATE TABLE IF NOT EXISTS record_nodes (
    owner TEXT NOT NULL,
    digest TEXT NOT NULL,
    id TEXT NOT NULL,
    type TEXT NOT NULL,
    complete INTEGER NOT NULL,
    PRIMARY KEY(owner,digest,id)
);
CREATE TABLE IF NOT EXISTS record_edges (
    owner TEXT NOT NULL,
    digest TEXT NOT NULL,
    id TEXT NOT NULL,
    relation TEXT NOT NULL,
    target_owner TEXT NOT NULL,
    target_digest TEXT NOT NULL,
    target_id TEXT NOT NULL,
    PRIMARY KEY(owner,digest,id,relation,target_owner,target_digest,target_id)
);
CREATE INDEX IF NOT EXISTS record_edges_reverse ON record_edges(target_owner,target_digest,target_id);
CREATE TABLE IF NOT EXISTS record_publications (
    owner TEXT NOT NULL,
    digest TEXT NOT NULL,
    publication TEXT NOT NULL,
    PRIMARY KEY(owner,digest,publication),
    FOREIGN KEY(owner,digest) REFERENCES record_sets(owner,digest)
);
CREATE TABLE IF NOT EXISTS record_published_acquisitions (
    receipt_id TEXT NOT NULL REFERENCES record_acquisitions(receipt_id),
    publication TEXT NOT NULL,
    PRIMARY KEY(receipt_id,publication)
);
-- Opaque snapshot IDs keep private sequence positions out of caller cursors.
CREATE TABLE IF NOT EXISTS record_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    view_key TEXT NOT NULL,
    cutoff INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS record_snapshot_sets (
    snapshot_id TEXT NOT NULL REFERENCES record_snapshots(snapshot_id),
    owner TEXT NOT NULL,
    digest TEXT NOT NULL,
    PRIMARY KEY(snapshot_id,owner,digest)
);
CREATE TABLE IF NOT EXISTS record_snapshot_receipts (
    snapshot_id TEXT NOT NULL REFERENCES record_snapshots(snapshot_id),
    receipt_id TEXT NOT NULL,
    PRIMARY KEY(snapshot_id,receipt_id)
);
CREATE TRIGGER IF NOT EXISTS record_sets_no_update BEFORE UPDATE ON record_sets
BEGIN SELECT RAISE(ABORT, 'record sets are immutable'); END;
CREATE TRIGGER IF NOT EXISTS record_sets_no_delete BEFORE DELETE ON record_sets
BEGIN SELECT RAISE(ABORT, 'record sets are immutable'); END;
CREATE TRIGGER IF NOT EXISTS record_acquisitions_no_update BEFORE UPDATE ON record_acquisitions
BEGIN SELECT RAISE(ABORT, 'record acquisitions are immutable'); END;
CREATE TRIGGER IF NOT EXISTS record_acquisitions_no_delete BEFORE DELETE ON record_acquisitions
BEGIN SELECT RAISE(ABORT, 'record acquisitions are immutable'); END;
CREATE TRIGGER IF NOT EXISTS record_publications_no_update BEFORE UPDATE ON record_publications
BEGIN SELECT RAISE(ABORT, 'record publications are immutable'); END;
CREATE TRIGGER IF NOT EXISTS record_publications_no_delete BEFORE DELETE ON record_publications
BEGIN SELECT RAISE(ABORT, 'record publications are immutable'); END;
CREATE TRIGGER IF NOT EXISTS record_published_acquisitions_no_update BEFORE UPDATE ON record_published_acquisitions
BEGIN SELECT RAISE(ABORT, 'record acquisition publications are immutable'); END;
CREATE TRIGGER IF NOT EXISTS record_published_acquisitions_no_delete BEFORE DELETE ON record_published_acquisitions
BEGIN SELECT RAISE(ABORT, 'record acquisition publications are immutable'); END;
