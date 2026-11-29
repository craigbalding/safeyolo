-- Host lifecycle receipts only. Work and its acceptance remain in Coord Work.
CREATE TABLE IF NOT EXISTS coord_lifecycle (
    agent_id TEXT PRIMARY KEY,
    document_json TEXT NOT NULL
);

-- Scheduled jobs share the host's canonical store, without an agent or Work.
CREATE TABLE IF NOT EXISTS coord_job_schedules (
    name TEXT PRIMARY KEY,
    document_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS coord_job_runs (
    name TEXT NOT NULL,
    sequence INTEGER NOT NULL,
    document_json TEXT NOT NULL,
    PRIMARY KEY (name, sequence)
);
