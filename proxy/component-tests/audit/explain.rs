use super::*;
use crate::{Event, Kind, Settings, Severity};
use std::{ffi::CString, os::unix::ffi::OsStrExt};

const ID: &str = "req-0123456789abcdef0123456789abcdef";

#[test]
fn interrupted_read_retries_without_losing_partial_text() {
    struct Interrupted {
        calls: usize,
    }
    impl Read for Interrupted {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            self.calls += 1;
            match self.calls {
                1 => {
                    out[0] = 0xc3;
                    Ok(1)
                }
                2 => Err(std::io::ErrorKind::Interrupted.into()),
                3 => {
                    out[..2].copy_from_slice(&[0xa9, b'\n']);
                    Ok(2)
                }
                _ => Ok(0),
            }
        }
    }
    let Ok((lines, incomplete)) = tail(&mut Interrupted { calls: 0 }) else {
        panic!("interrupted read must resume")
    };
    assert!(!incomplete);
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].as_slice(), "é".as_bytes());
}

fn event(index: usize) -> Event {
    let mut event = Event::new("traffic.owned", Kind::Traffic, Severity::Low, "owned");
    event.request_id = Some(ID.into());
    event.agent = Some("alice".into());
    event.details = json!({"index":index}).into();
    event
}
fn row(index: usize) -> String {
    json!({"schema_version":2, "ts":"2026-01-02T03:04:05Z", "event":"traffic.owned", "kind":"traffic",
        "severity":"low", "summary":"Owned fixture", "request_id":ID,"agent":"alice", "details":{"index":index}}).to_string()
}
fn writer(path: &Path, backups: i32) -> Writer {
    Writer::new(
        path.into(),
        Settings {
            backups: backups.into(),
            ..Settings::default()
        },
    )
}
fn json_report(writer: &Writer) -> Value {
    let mut report = writer.explain(ID, "alice").unwrap();
    let value = serde_json::from_str(&report.render_json(false).unwrap()).unwrap();
    wipe(&mut report);
    value
}

#[test]
fn connect_lookup_links_only_the_actual_outer_and_inner_requests_for_the_agent() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit.jsonl");
    let writer = writer(&path, 2);
    let inner = "req-11111111111111111111111111111111";
    let sibling = "req-22222222222222222222222222222222";
    let unrelated = "req-33333333333333333333333333333333";
    let rows = [
        (
            ID,
            "alice",
            "traffic.request_outcome",
            json!({"connection_id":"shared","status":200}),
        ),
        (
            inner,
            "alice",
            "traffic.connect_request",
            json!({"connection_id":"shared","connect_request_id":ID}),
        ),
        (
            inner,
            "alice",
            "traffic.request_outcome",
            json!({"connection_id":"shared","status":403}),
        ),
        (
            sibling,
            "alice",
            "traffic.connect_request",
            json!({"connection_id":"shared","connect_request_id":ID}),
        ),
        (
            sibling,
            "alice",
            "traffic.request_outcome",
            json!({"connection_id":"shared","status":200}),
        ),
        (
            unrelated,
            "alice",
            "traffic.request_outcome",
            json!({"connection_id":"shared","connect_request_id":ID}),
        ),
        (
            inner,
            "bob",
            "traffic.request_outcome",
            json!({"connection_id":"shared","private":"bob"}),
        ),
    ];
    for (id, agent, name, details) in rows {
        let mut event = Event::new(name, Kind::Traffic, Severity::Low, "observed");
        event.request_id = Some(id.into());
        event.agent = Some(agent.into());
        event.details = details.into();
        writer.emit(event).unwrap();
    }
    let report = |id, agent| {
        let mut result = writer.explain(id, agent).unwrap();
        let json: Value = serde_json::from_str(&result.render_json(false).unwrap()).unwrap();
        wipe(&mut result);
        json
    };
    let outer = report(ID, "alice");
    assert_eq!(outer["status"], "complete");
    assert_eq!(outer["events"].as_array().unwrap().len(), 5);
    assert!(
        outer["events"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["agent"] == "alice" && row["request_id"] != unrelated)
    );
    let child = report(inner, "alice");
    assert_eq!(child["events"].as_array().unwrap().len(), 3);
    assert!(
        child["events"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["request_id"] == ID || row["request_id"] == inner)
    );
    assert_eq!(report(ID, "bob")["events"], json!([]));
    assert_eq!(
        report(unrelated, "alice")["events"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    // Approval readers keep their exact request lookup; CONNECT links belong
    // only to the agent's explanation of network evidence.
    let mut approvals = approval(&writer, &path, &2.into(), ID).unwrap();
    assert_eq!(approvals.as_array().unwrap().len(), 1);
    wipe(&mut approvals);
}

#[test]
fn linked_rows_before_the_edge_survive_rotation_and_replay_budget_overflow() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit.jsonl");
    let backup = directory.path().join("audit.jsonl.1");
    let writer = writer(&path, 1);
    let mut child: Value = serde_json::from_str(&row(1)).unwrap();
    child["request_id"] = json!("child");
    let mut link = child.clone();
    link["event"] = json!("traffic.connect_request");
    link["details"] = json!({"connect_request_id":ID});
    let mut private = child.clone();
    private["agent"] = json!("bob");
    let parent: Value = serde_json::from_str(&row(2)).unwrap();
    fs::write(&backup, format!("{link}\n{parent}")).unwrap();
    let mut other = child.clone();
    other["request_id"] = json!("other");

    for size in [0, LINK_REPLAY_BYTES + 1] {
        other["details"]["padding"] = json!("a".repeat(size));
        fs::write(&path, format!("{other}\n{child}\n{private}")).unwrap();
        let report = json_report(&writer);
        assert_eq!(report["status"], "complete");
        assert_eq!(report["events"], json!([child, link, parent]));
    }
    fs::write(&backup, parent.to_string()).unwrap();
    assert_eq!(json_report(&writer)["events"], json!([parent]));
}

#[test]
fn strict_owner_filter_file_order_suffix_and_gaps() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit.log");
    fs::write(&path, format!("{}\n\n", row(0))).unwrap();
    let changed = |agent: Option<&str>, request: &str| {
        let mut value: Value = serde_json::from_str(&row(99)).unwrap();
        if let Some(agent) = agent {
            value["agent"] = json!(agent);
        } else {
            value.as_object_mut().unwrap().remove("agent");
        }
        value["request_id"] = json!(request);
        value["details"]["attribution"] = json!({"evidence_owner":"alice"});
        value.to_string()
    };
    let records = [
        row(1),
        changed(Some("bob"), ID),
        changed(None, ID),
        changed(Some("alice"), "other"),
        row(2),
    ];
    fs::write(directory.path().join("audit.jsonl.1"), records.join("\n")).unwrap();
    fs::write(directory.path().join("audit.jsonl.3"), row(3)).unwrap();
    fs::write(directory.path().join("audit.log.1"), row(99)).unwrap();
    let report = json_report(&writer(&path, 3));
    assert_eq!(report["status"], "complete");
    assert_eq!(
        report["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["details"]["index"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        [0, 1, 2, 3]
    );
    let foreign = writer(&path, 3).explain(ID, "charlie").unwrap();
    assert!(
        foreign.as_object().unwrap()["events"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn universal_newlines_strip_final_line_and_utf8_chunk_boundary() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("events.");
    let prefix = " ".repeat(8191);
    fs::write(
        &path,
        format!("{prefix}\t{}\r\n{}\r{}\n{}", row(0), row(1), row(2), row(3)),
    )
    .unwrap();
    fs::write(directory.path().join("events..jsonl.1"), row(4)).unwrap();
    let report = json_report(&writer(&path, 1));
    assert_eq!(report["events"].as_array().unwrap().len(), 5);
    assert_eq!(report["status"], "complete");
    // A non-JSON separator cannot merge two current envelopes.
    fs::write(&path, format!("{}\u{0085}{}", row(0), row(1))).unwrap();
    assert_eq!(
        writer(&path, 0).explain(ID, "alice").unwrap_err().kind(),
        ExplainErrorKind::Value
    );
}

#[test]
fn each_file_has_its_own_tail_and_invalid_utf8_is_not_hidden_before_it() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit.jsonl");
    let lines = (0..=MAX_LINES).map(row).collect::<Vec<_>>().join("\n");
    fs::write(&path, lines).unwrap();
    fs::write(directory.path().join("audit.jsonl.1"), row(MAX_LINES + 1)).unwrap();
    let report = json_report(&writer(&path, 1));
    assert_eq!(report["status"], "incomplete_search");
    assert_eq!(report["searched_lines_per_file"], MAX_LINES);
    let events = report["events"].as_array().unwrap();
    assert_eq!(events.len(), MAX_LINES + 1);
    assert_eq!(events[0]["details"]["index"], 1);
    assert_eq!(events.last().unwrap()["details"]["index"], MAX_LINES + 1);
    fs::write(
        &path,
        [b"\xff\n".as_slice(), "\n".repeat(MAX_LINES).as_bytes()].concat(),
    )
    .unwrap();
    assert_eq!(
        writer(&path, 0).explain(ID, "alice").unwrap_err().kind(),
        ExplainErrorKind::UnicodeDecode
    );
}

#[test]
fn io_failure_discards_that_file_and_continues_but_other_errors_escape() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit.jsonl");
    fs::create_dir(&path).unwrap();
    fs::write(directory.path().join("audit.jsonl.1"), row(1)).unwrap();
    let report = json_report(&writer(&path, 1));
    assert_eq!(report["status"], "error");
    assert_eq!(report["events"].as_array().unwrap().len(), 1);
    for (name, bytes, expected) in [
        ("array", b"[]".as_slice(), ExplainErrorKind::Value),
        ("null", b"null".as_slice(), ExplainErrorKind::Value),
        (
            "unicode",
            b"\xff".as_slice(),
            ExplainErrorKind::UnicodeDecode,
        ),
        (
            "surrogate",
            br#"{"unrelated":"\ud800"}"#.as_slice(),
            ExplainErrorKind::Value,
        ),
    ] {
        let path = directory.path().join(name);
        fs::write(&path, bytes).unwrap();
        assert_eq!(
            writer(&path, 0).explain(ID, "alice").unwrap_err().kind(),
            expected
        );
    }
    // A disappearing retained file is a per-file read error, not missing history.
    let absent = directory.path().join("removed-after-enumeration");
    let scan = scan(
        &[absent, directory.path().join("audit.jsonl.1")],
        ID,
        "alice",
    )
    .unwrap();
    assert!(scan.read_error);
    assert_eq!(scan.events.as_array().unwrap().len(), 1);
}

#[test]
fn current_typed_payload_is_preserved_and_invalid_envelopes_are_not_hidden() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("audit.jsonl");
    let writer = writer(&path, 0);
    let mut current = event(0);
    current.details = CircuitValue::parse_json(
        r#"{"values":[NaN,Infinity,-Infinity,1e9999,-0.0,18446744073709551616000]}"#,
    )
    .unwrap();
    writer.emit(current).unwrap();
    assert!(writer.wait_for_drain(Duration::from_secs(2)).unwrap());
    let mut report = writer.explain(ID, "alice").unwrap();
    let encoded = report.render_json(false).unwrap();
    assert!(encoded.contains("null, null, null, null, -0.0, 18446744073709551616000"));
    wipe(&mut report);
    for invalid in [
        "[]",
        "null",
        "not json",
        r#"{"request_id":"other", "agent":"bob"}"#,
    ] {
        fs::write(&path, invalid).unwrap();
        assert_eq!(
            writer.explain(ID, "alice").unwrap_err().kind(),
            ExplainErrorKind::Value
        );
    }
    assert!(writer.shutdown(Duration::from_secs(2)).unwrap());
}

#[test]
fn first_write_is_visible_and_empty_writer_does_not_create_log() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("new/audit.jsonl");
    let writer = writer(&path, 2);
    assert_eq!(json_report(&writer)["status"], "complete");
    assert!(!path.exists());
    writer.emit(event(1)).unwrap();
    let report = json_report(&writer);
    assert_eq!(report["status"], "complete");
    assert_eq!(report["events"].as_array().unwrap().len(), 1);
    assert!(writer.shutdown(Duration::from_secs(2)).unwrap());
}

#[test]
fn real_blocked_writer_timeout_status_is_latched_and_error_has_precedence() {
    for read_error in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("audit.jsonl");
        let name = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: owned pathname, no shared/operational filesystem access.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        if read_error {
            fs::create_dir(directory.path().join("audit.jsonl.1")).unwrap();
        }
        fs::write(
            directory.path().join("audit.jsonl.2"),
            format!("{}\n{}", "\n".repeat(MAX_LINES), row(2)),
        )
        .unwrap();
        let writer = writer(&path, 2);
        // The actual worker blocks opening the FIFO until the authoritative
        // scan begins after its drain timeout. No fake pending counter.
        writer.emit(event(1)).unwrap();
        let report = json_report(&writer);
        assert_eq!(
            report["status"],
            if read_error { "error" } else { "pending" }
        );
        assert_eq!(report["searched_lines_per_file"], MAX_LINES);
        assert_eq!(report["events"].as_array().unwrap().len(), 2);
        assert!(writer.wait_for_drain(Duration::from_secs(2)).unwrap());
        assert_eq!(writer.pending_count().unwrap(), 0);
        assert!(writer.shutdown(Duration::from_secs(2)).unwrap());
    }
}

#[test]
fn source_path_names_negative_backups_and_parent_directory_spelling() {
    if std::env::var_os("SAFEYOLO_OWNED_EXPLAIN_PATH_CHILD").is_some() {
        assert_eq!(json_report(&writer(Path::new(""), -1))["status"], "error");
        assert_eq!(
            writer(Path::new(""), 1)
                .explain(ID, "alice")
                .unwrap_err()
                .kind(),
            ExplainErrorKind::Value
        );
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let current = directory.path().join("inner/..");
    fs::create_dir(directory.path().join("inner")).unwrap();
    let rotated = directory.path().join("inner/...jsonl.1");
    fs::write(&rotated, row(1)).unwrap();
    assert_eq!(
        retained(&current, &1.into()).unwrap(),
        [current.clone(), rotated]
    );
    assert_eq!(json_report(&writer(&current, 1))["status"], "error");
    let ordinary_backup = directory.path().join("inner.jsonl.1");
    fs::write(&ordinary_backup, row(2)).unwrap();
    for spelling in ["inner/.", "inner/"] {
        let path = directory.path().join(spelling);
        assert_eq!(
            retained(&path, &1.into()).unwrap(),
            [path, ordinary_backup.clone()]
        );
    }
    assert_eq!(
        retained(Path::new("."), &1.into()).unwrap_err().kind(),
        ExplainErrorKind::Value
    );
    assert_eq!(
        retained(Path::new("/"), &1.into()).unwrap_err().kind(),
        ExplainErrorKind::Value
    );
    assert_eq!(json_report(&writer(Path::new("."), -1))["status"], "error");
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("audit::explain::tests::source_path_names_negative_backups_and_parent_directory_spelling")
        .current_dir(directory.path())
        .env("SAFEYOLO_OWNED_EXPLAIN_PATH_CHILD", "1")
        .output().unwrap();
    assert!(child.status.success(), "owned-path child failed");
}

#[test]
fn close_failure_preserves_only_retention_flag_reached_before_close() {
    let mut data = std::io::Cursor::new("\n".repeat(MAX_LINES + 1).into_bytes());
    let result = tail(&mut data);
    let failed_close = || Err(super::super::Error(super::super::ErrorKind::Io));
    assert!(matches!(
        close_tail(result, failed_close()),
        Err(ReadError::Io { incomplete: true })
    ));
    assert!(matches!(
        close_tail(Err(ReadError::Io { incomplete: false }), failed_close()),
        Err(ReadError::Io { incomplete: false })
    ));
    assert!(matches!(
        close_tail(Err(ReadError::Unicode), failed_close()),
        Err(ReadError::Io { incomplete: false })
    ));
}

#[test]
fn attempt_scope_survives_runtime_change_but_excludes_other_sandbox_runs_and_instances() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let writer = writer(&path, 1);
    let attempt = "b".repeat(32);
    let run = safeyolo_agent_run::AgentRun {
        agent: "alice".into(),
        agent_id: "agent-a".into(),
        run_id: "a".repeat(32),
    };
    let mut scope = crate::RequestScope {
        instance_id: "selected".into(),
        runtime_id: "after-restart".into(),
        client_connection_id: "diagnostic".into(),
        sandbox_run: Some(run.clone()),
    };
    let mut received = Event::new(
        "coord.send_received",
        Kind::Coord,
        Severity::Low,
        "Local room send received",
    );
    received.request_id = Some(ID.into());
    received.agent = Some("alice".into());
    received.details = json!({"attempt_id":attempt,"connection_id":"client"}).into();
    received.bind_request_scope("selected", "original", "client", Some(&run));
    let line = received
        .encode_at(time::OffsetDateTime::UNIX_EPOCH)
        .unwrap();
    fs::write(&path, format!("{line}\n")).unwrap();
    let lookup = |scope: &crate::RequestScope| {
        let doc = writer.explain_attempt(&attempt, "alice", scope).unwrap();
        serde_json::from_str::<Value>(&doc.render_json(false).unwrap()).unwrap()
    };
    assert_eq!(lookup(&scope)["request_id"], ID);
    scope.instance_id = "unrelated".into();
    assert_eq!(lookup(&scope)["correlation"], "unavailable");
    scope.instance_id = "selected".into();
    scope.sandbox_run.as_mut().unwrap().run_id = "d".repeat(32);
    assert_eq!(lookup(&scope)["correlation"], "unavailable");
    scope.sandbox_run = None;
    assert_eq!(lookup(&scope)["correlation"], "unavailable");
    scope.sandbox_run = Some(run);
    fs::write(&path, format!("{line}\n{line}\n")).unwrap();
    assert_eq!(lookup(&scope)["correlation"], "ambiguous");
}

#[test]
fn attempt_replays_only_same_connection_facts_across_rotation_and_budget_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let writer = writer(&path, 1);
    let attempt = "a".repeat(32);
    let scope = crate::RequestScope {
        instance_id: "selected".into(),
        runtime_id: "after-restart".into(),
        client_connection_id: "diagnostic".into(),
        sandbox_run: None,
    };
    let record = |name, kind, conn: &str, mut details: Value| {
        let mut event = Event::new(name, kind, Severity::Low, "fixture");
        event.request_id = Some(ID.into());
        event.agent = Some("alice".into());
        details["connection_id"] = json!(conn);
        event.details = details.into();
        event.bind_request_scope("selected", "original", conn, None);
        event.encode_at(time::OffsetDateTime::UNIX_EPOCH).unwrap()
    };
    let arrival = record(
        "coord.send_received",
        Kind::Coord,
        "client",
        json!({"attempt_id":attempt}),
    );
    let progress = record(
        "coord.publish_progress",
        Kind::Coord,
        "client",
        json!({"attempt_id":attempt,"stage":"read_body","elapsed_ms":20,"cancelled":true}),
    );
    fs::write(
        writer::backup(&path, &1.into()),
        format!("{arrival}\n{progress}\n"),
    )
    .unwrap();
    let outcome = record(
        "traffic.request_outcome",
        Kind::Traffic,
        "client",
        json!({"status":502,"decision":"error","coverage":"local_endpoint"}),
    );
    let unrelated = record(
        "agent.api_response",
        Kind::Agent,
        "other",
        json!({"status":503}),
    );
    for n in [0, LINK_REPLAY_BYTES + 1] {
        let mut padding: Value = serde_json::from_str(&row(0)).unwrap();
        padding["details"]["padding"] = json!("a".repeat(n));
        fs::write(&path, format!("{unrelated}\n{outcome}\n{padding}\n")).unwrap();
        let data = writer.explain_attempt(&attempt, "alice", &scope).unwrap();
        let result: Value = serde_json::from_str(&data.render_json(false).unwrap()).unwrap();
        assert_eq!(result["diagnoses"][0]["id"], "coord.publish_interrupted");
        assert_eq!(result["events"].as_array().unwrap().len(), 2);
        assert_eq!(result["facts"].as_array().unwrap().len(), 3);
    }
}
