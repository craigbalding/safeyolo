use crate::Runtime;
use serde_json::Value;
use std::{collections::HashSet, path::Path, time::Duration};

const LIMIT: Duration = Duration::from_secs(5);

pub fn records(runtime: &Runtime, directory: &Path) -> Vec<Value> {
    assert!(runtime.audit.wait_for_drain(LIMIT).unwrap());
    std::fs::read_to_string(directory.join("audit.jsonl"))
        .unwrap()
        .lines()
        .map(|line| crate::audit::parse_record(line).unwrap())
        .collect()
}

pub fn connections(rows: &[Value], leg: &str, state: &str) -> Vec<Value> {
    rows.iter()
        .filter(|row| {
            row["event"] == "network.connection"
                && row["details"]["leg"] == leg
                && (row["details"]["state"] == state
                    || (state == "terminal"
                        && matches!(row["details"]["state"].as_str(), Some("closed" | "failed"))))
        })
        .map(|row| row["details"].clone())
        .collect()
}

pub fn assert_pairs(rows: &[Value]) {
    let opened: Vec<_> = rows
        .iter()
        .filter(|row| row["event"] == "network.connection" && row["details"]["state"] == "open")
        .collect();
    let ids: HashSet<_> = opened
        .iter()
        .map(|row| row["details"]["connection_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), opened.len(), "duplicate open records");
    for open in opened {
        let details = &open["details"];
        let ended: Vec<_> = rows
            .iter()
            .filter(|row| {
                row["event"] == "network.connection"
                    && row["details"]["connection_id"] == details["connection_id"]
                    && matches!(row["details"]["state"].as_str(), Some("closed" | "failed"))
            })
            .collect();
        assert_eq!(ended.len(), 1, "one terminal record per real connection");
        let end = &ended[0]["details"];
        for field in [
            "instance_id",
            "runtime_id",
            "started_at",
            "leg",
            "transport",
            "client_connection_id",
        ] {
            assert_eq!(details[field], end[field], "{field}");
        }
        assert!(!details["started_at"].as_str().unwrap().is_empty());
        assert!(details["ended_at"].is_null());
        assert!(end["ended_at"].is_string());
        assert_eq!(open["schema_version"], 2);
        assert_eq!(open["agent"], "alice");
        assert_eq!(
            details["attribution"]["trusted_transport_identity"],
            "alice"
        );
        assert_eq!(details["attribution"]["initiator"], "unknown");
        assert_eq!(details["ingress"], "agent-uds");
    }
}
