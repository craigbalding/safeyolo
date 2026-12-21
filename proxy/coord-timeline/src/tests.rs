use super::*;

fn fixture(conn: &Connection) {
    conn.execute_batch(include_str!("../../src/coord_schema.sql"))
        .unwrap();
    conn.execute_batch(include_str!("../../src/coord_work_schema.sql"))
        .unwrap();
    conn.execute_batch(SCHEMA).unwrap();
    conn.execute("INSERT INTO instance VALUES('instance-test')", [])
        .unwrap();
    conn.execute("INSERT INTO rooms VALUES('room','selected',1)", [])
        .unwrap();
    conn.execute("INSERT INTO rooms VALUES('private','private',1)", [])
        .unwrap();
}

fn work() -> Value {
    json!({"room_id":"room","work_id":"work-test","version":1,"claim_generation":0,
        "target_generation":0,"state":"open","assignee":{"kind":"agent","id":"worker"},
        "title":"private prompt marker","short_result":"raw command marker"})
}

fn revision(conn: &Connection, work: &Value, actor: &str, operation: &str, at: i64) {
    let id = work["work_id"].as_str().unwrap();
    let room = work["room_id"].as_str().unwrap();
    let version = work["version"].as_i64().unwrap();
    let op_id = format!("{id}-{version}");
    conn.execute(
        "INSERT INTO coord_work_revisions VALUES(?1,?2,?3,?4,'test','agent',?5,?6,?7)",
        params![id, room, version, work.to_string(), actor, op_id, at],
    )
    .unwrap();
    conn.execute("INSERT INTO coord_work VALUES(?1,?2,?3,?4,?5) ON CONFLICT(work_id) DO UPDATE SET version=excluded.version,state=excluded.state,document_json=excluded.document_json",params![id,room,version,work["state"].as_str(),work.to_string()]).unwrap();
    conn.execute(
        "INSERT INTO coord_operations VALUES('agent',?1,?2,?3,'hash','success',?4,?5)",
        params![
            actor,
            format!("coord.work.{operation}"),
            op_id,
            json!({"work":work}).to_string(),
            at
        ],
    )
    .unwrap();
}

#[test]
fn one_event_page_remains_bounded_as_unrelated_room_history_grows() {
    let conn = Connection::open_in_memory().unwrap();
    fixture(&conn);
    let mut selected = work();
    revision(&conn, &selected, "worker", "create", 1);
    selected["work_id"] = json!("review");
    selected["check"] = json!({"subject":{"root_work_id":"work-test"}});
    revision(&conn, &selected, "worker", "factory_check", 2);

    let read = || {
        let mut query = conn.prepare(FEED).unwrap();
        let event: String = query
            .query_row(params!["room", "work-test", 20000, 0, "", 1], |row| {
                row.get(1)
            })
            .unwrap();
        assert_eq!(event, "revision:work-test:00000000000000000001");
        query.get_status(rusqlite::StatementStatus::VmStep)
    };
    let initial = read();
    for index in 0..500 {
        let id = format!("unrelated-{index}");
        let mut item = work();
        item["work_id"] = json!(id);
        revision(&conn, &item, "worker", "create", 100 + index);
        conn.execute("INSERT INTO coord_operations VALUES('agent','worker','coord.work.receive_action',?1,'h','success',?2,100)",params![id,json!({"action":{"work_id":id}}).to_string()]).unwrap();
        conn.execute(
            "INSERT INTO coord_work_access VALUES(?1,'room',?1,'{}','{}',1,100)",
            [&id],
        )
        .unwrap();
        conn.execute("INSERT INTO coord_work_supervisor VALUES(?1,NULL,'room',?1,'action','worker',100,100,'{}')",[&id]).unwrap();
    }
    assert!(
        read() < initial + 100,
        "unrelated history expanded one event's read"
    );
}

#[test]
fn canonical_action_identity_survives_claim_and_changes_on_continuation() {
    let mut work = work();
    let original = assignment(&work).unwrap();
    // Retain the canonical identity already used by current delivery receipts.
    assert_eq!(
        original["key"],
        "action-48fab0464f310e51492165271064caa4cc0babd12e16bc2091f9920a37396d64"
    );
    work["state"] = json!("claimed");
    work["claim_generation"] = json!(1);
    assert_eq!(assignment(&work).unwrap()["key"], original["key"]);
    work["claim_generation"] = json!(2);
    assert_ne!(assignment(&work).unwrap()["key"], original["key"]);
    work["check"] = json!({"reviewer":{"kind":"agent","id":"worker"},"independent":true,"subject":{"producer":{"kind":"agent","id":"worker"}}});
    assert!(assignment(&work).is_none());
}

#[test]
fn supervisor_replay_retains_event_and_receipt_and_never_promotes_reported_origin() {
    let conn = Connection::open_in_memory().unwrap();
    fixture(&conn);
    let work = work();
    revision(&conn, &work, "selector", "create", 100);
    let action = assignment(&work).unwrap();
    let invocation = supervisor::Invocation {
        id: format!("invocation-{}", "1".repeat(32)),
        harness: "codex".into(),
        prepared_at: 150,
        spawned_at: Some(160),
        startup_at: Some(180),
        finished_at: Some(250),
        finish: Some("exit".into()),
        exit_code: Some(0),
        exit_signal: None,
    };
    let report = supervisor::Report::Invocation {
        invocation: invocation.clone(),
        actions: vec![action.clone()],
    };
    supervisor::record(&conn, "room", "worker", &report, 300).unwrap();
    supervisor::record(&conn, "room", "worker", &report, 400).unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT COUNT(*),MAX(received_at) FROM coord_work_supervisor",
            [],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
        )
        .unwrap(),
        (4, 300)
    );
    let page = page(
        &conn,
        "room",
        "selected",
        "work-test",
        PageOptions {
            after: "",
            limit: 50,
            stale: false,
        },
        500,
        &[],
    )
    .unwrap();
    assert_eq!(page["invocations"].as_array().unwrap().len(), 1);
    assert_eq!(page["invocations"][0]["duration_ms"], 90);
    let prepared = page["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["observation"]["kind"] == "prepared")
        .unwrap();
    assert_eq!(prepared["at"], 150);
    assert_eq!(prepared["received_at"], 300);
    for event in page["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["source"] == "supervisor")
    {
        assert_eq!(
            event["observation"]["origin"],
            "authenticated_participant_report"
        );
        assert_eq!(event["observation"]["trusted_scheduler"], false);
    }
    let mut changed = invocation;
    changed.spawned_at = Some(161);
    let report = supervisor::Report::Invocation {
        invocation: changed,
        actions: vec![action],
    };
    assert_eq!(
        supervisor::record(&conn, "room", "worker", &report, 600)
            .unwrap_err()
            .0,
        409
    );
}

#[test]
fn host_decision_has_its_own_origin_clock_and_readable_blocker() {
    let conn = Connection::open_in_memory().unwrap();
    fixture(&conn);
    let work = work();
    revision(&conn, &work, "selector", "create", 100);
    let action = assignment(&work).unwrap();
    let report = supervisor::Report::Invocation {
        invocation: supervisor::Invocation {
            id: format!("invocation-{}", "2".repeat(32)),
            harness: "codex".into(),
            prepared_at: 101,
            spawned_at: Some(110),
            startup_at: None,
            finished_at: Some(120),
            finish: Some("exit".into()),
            exit_code: Some(0),
            exit_signal: None,
        },
        actions: vec![action.clone()],
    };
    // A participant can replay the public identifier and invent other times.
    // Neither the batch nor terminal conflict checks can poison host facts.
    let mut forged = report.clone();
    if let supervisor::Report::Invocation { invocation, .. } = &mut forged {
        invocation.spawned_at = Some(102);
        invocation.finished_at = Some(103);
    }
    supervisor::record(&conn, "room", "worker", &forged, 130).unwrap();
    supervisor::record_host(&conn, "room", "worker", &report, 140, None).unwrap();
    supervisor::record_host(&conn, "room", "worker", &report, 150, None).unwrap();
    let invocations = supervisor::invocations(&conn, "room", "work-test", 200).unwrap();
    assert_eq!(invocations.len(), 2);
    let host = invocations
        .iter()
        .find(|i| i["origin"] == "protected_host_supervisor")
        .unwrap();
    assert_eq!(host["duration_ms"], 10);
    assert_eq!(host["clock"], "coord_host_unix_ms");
    let capacity = supervisor::Report::Capacity {
        action: action.clone(),
        observed_at: 160,
        cursor: 4,
    };
    supervisor::record(&conn, "room", "worker", &capacity, 161).unwrap();
    assert!(
        supervisor::decision(&conn, "room", action["key"].as_str().unwrap(), 200)
            .unwrap()
            .is_none()
    );
    supervisor::record_host(
        &conn,
        "room",
        "worker",
        &capacity,
        162,
        Some(("known-invocation", Some("known-work"))),
    )
    .unwrap();
    let wait = wait(&conn, "room", &action, 200).unwrap();
    assert_eq!(wait["cause"]["status"], "observed");
    assert_eq!(wait["cause"]["at"], 160);
    assert_eq!(wait["cause"]["blocking_invocation_id"], "known-invocation");
    assert_eq!(
        wait["cause"]["blocking_work"],
        json!({"room_name":"selected","work_id":"known-work"})
    );
    assert!(
        supervisor::decision(&conn, "private", action["key"].as_str().unwrap(), 200)
            .unwrap()
            .is_none()
    );
}

#[test]
fn busy_overlap_is_room_scoped_unknown_and_spawn_gap_has_no_duration() {
    let conn = Connection::open_in_memory().unwrap();
    fixture(&conn);
    let work = work();
    revision(&conn, &work, "selector", "create", 100);
    let mut private = work.clone();
    private["room_id"] = json!("private");
    private["work_id"] = json!("private-work");
    revision(&conn, &private, "selector", "create", 100);
    let invocation = supervisor::Invocation {
        id: format!("invocation-{}", "2".repeat(32)),
        harness: "pi".into(),
        prepared_at: 110,
        spawned_at: Some(120),
        startup_at: None,
        finished_at: Some(200),
        finish: Some("interrupted".into()),
        exit_code: None,
        exit_signal: None,
    };
    let report = supervisor::Report::Invocation {
        invocation: invocation.clone(),
        actions: vec![assignment(&private).unwrap()],
    };
    supervisor::record(&conn, "private", "worker", &report, 210).unwrap();
    assert!(
        supervisor::overlap(&conn, "room", "worker", "other", 150, 300)
            .unwrap()
            .is_none()
    );
    let report = supervisor::Report::Invocation {
        invocation: invocation.clone(),
        actions: vec![assignment(&work).unwrap()],
    };
    supervisor::record(&conn, "room", "worker", &report, 210).unwrap();
    let overlap = supervisor::overlap(&conn, "room", "worker", "other", 150, 300)
        .unwrap()
        .unwrap();
    assert_eq!(overlap["cause"], "unknown");
    assert_eq!(overlap["status"], "reported_interval_overlap");
    let mut gap = invocation;
    gap.id = format!("invocation-{}", "3".repeat(32));
    gap.spawned_at = None;
    supervisor::record(
        &conn,
        "room",
        "worker",
        &supervisor::Report::Invocation {
            invocation: gap,
            actions: vec![assignment(&work).unwrap()],
        },
        220,
    )
    .unwrap();
    let invocations = supervisor::invocations(&conn, "room", "work-test", 300).unwrap();
    assert!(invocations[0]["duration_ms"].is_null());
    assert!(
        invocations[0]["coverage"]
            .as_str()
            .unwrap()
            .contains("spawn unobserved")
    );
}

#[test]
fn continued_claim_is_selection_until_matching_read_and_survives_restart() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("work.db");
    let mut work = work();
    let conn = Connection::open(&path).unwrap();
    fixture(&conn);
    revision(&conn, &work, "selector", "create", 100);
    work["version"] = json!(2);
    work["claim_generation"] = json!(1);
    work["state"] = json!("done");
    revision(&conn, &work, "worker", "complete", 200);
    work["version"] = json!(3);
    work["claim_generation"] = json!(2);
    work["state"] = json!("claimed");
    work["continuation"] = json!({"previous_work_version":2,"selected_at":300,"claim_generation":2,"participant":{"kind":"agent","id":"worker"}});
    // Even a participant who selects its own continuation has not read it.
    revision(&conn, &work, "worker", "continue", 300);
    let action = assignment(&work).unwrap();
    let initial = page(
        &conn,
        "room",
        "selected",
        "work-test",
        PageOptions {
            after: "",
            limit: 50,
            stale: false,
        },
        350,
        std::slice::from_ref(&action),
    )
    .unwrap();
    assert_eq!(initial["pending"][0]["ready_at"], 300);
    assert!(initial["pending"][0]["first_participant_access"].is_null());
    record_access(&conn, "room", &work, &action["participant"], &action, 360).unwrap();
    drop(conn);
    let conn = Connection::open(&path).unwrap();
    record_access(&conn, "room", &work, &action["participant"], &action, 400).unwrap();
    let result = page(
        &conn,
        "room",
        "selected",
        "work-test",
        PageOptions {
            after: "",
            limit: 50,
            stale: false,
        },
        500,
        &[action],
    )
    .unwrap();
    assert_eq!(result["pending"][0]["first_participant_access"]["at"], 360);
    assert_eq!(result["pending"][0]["ready_to_access_ms"], 60);
    assert_eq!(result["pending"][0]["observed_execution"], Value::Null);
    assert_eq!(
        result["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["source"] == "access")
            .count(),
        1
    );
    assert!(!result.to_string().contains("private prompt marker"));
    assert!(!result.to_string().contains("raw command marker"));
}

#[test]
fn paging_is_bounded_and_stable_at_identical_timestamps_and_scope() {
    let conn = Connection::open_in_memory().unwrap();
    fixture(&conn);
    let mut work = work();
    revision(&conn, &work, "selector", "create", 100);
    work["version"] = json!(2);
    work["state"] = json!("claimed");
    work["claim_generation"] = json!(1);
    revision(&conn, &work, "worker", "claim", 100);
    let action = assignment(&work).unwrap();
    record_access(&conn, "room", &work, &action["participant"], &action, 100).unwrap();
    let mut private = work.clone();
    private["room_id"] = json!("private");
    private["work_id"] = json!("secret-work");
    private["version"] = json!(1);
    revision(&conn, &private, "secret-reader", "claim", 100);
    let all = page(
        &conn,
        "room",
        "selected",
        "work-test",
        PageOptions {
            after: "",
            limit: 200,
            stale: false,
        },
        200,
        &[],
    )
    .unwrap();
    let mut events = Vec::new();
    let mut after = String::new();
    loop {
        let result = page(
            &conn,
            "room",
            "selected",
            "work-test",
            PageOptions {
                after: &after,
                limit: 1,
                stale: false,
            },
            if after.is_empty() { 300 } else { 400 },
            &[],
        )
        .unwrap();
        events.extend(
            result["events"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["event_id"].clone()),
        );
        let Some(next) = result["next_after"].as_str() else {
            break;
        };
        if after.is_empty() {
            // A commit between requests advances the current Work. Continuation
            // still uses the first page's cutoff, including ties at its cursor.
            work["version"] = json!(3);
            revision(&conn, &work, "worker", "continue", 301);
        }
        assert_ne!(next, after);
        after = next.into();
    }
    assert_eq!(
        events,
        all["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["event_id"].clone())
            .collect::<Vec<_>>()
    );
    assert!(!all.to_string().contains("secret-work"));
    assert!(
        page(
            &conn,
            "private",
            "private",
            "secret-work",
            PageOptions {
                after: &after,
                limit: 1,
                stale: false
            },
            300,
            &[]
        )
        .is_err()
    );
    assert!(
        page(
            &conn,
            "room",
            "selected",
            "work-test",
            PageOptions {
                after: "",
                limit: 0,
                stale: false
            },
            300,
            &[]
        )
        .is_err()
    );
    let stale = page(
        &conn,
        "room",
        "selected",
        "work-test",
        PageOptions {
            after: "",
            limit: 50,
            stale: true,
        },
        900,
        &[action],
    )
    .unwrap();
    assert_eq!(stale["observed_at"], 301);
    assert_eq!(stale["source"]["freshness"], "stale");
    assert_eq!(stale["pending"][0]["open_age_ms"], 201);
    assert_eq!(duration(Some(200), Some(100)), Value::Null);
}

#[test]
fn missing_ready_boundary_stays_unknown_and_reassignment_ends_the_original_attempt() {
    let conn = Connection::open_in_memory().unwrap();
    fixture(&conn);
    let mut work = work();
    work["version"] = json!(10);
    work["state"] = json!("claimed");
    work["claim_generation"] = json!(4);
    revision(&conn, &work, "worker", "publish_output", 200);
    let original = assignment(&work).unwrap();
    let result = page(
        &conn,
        "room",
        "selected",
        "work-test",
        PageOptions {
            after: "",
            limit: 50,
            stale: false,
        },
        300,
        std::slice::from_ref(&original),
    )
    .unwrap();
    assert_eq!(result["pending"][0]["ready_at"], Value::Null);
    assert_eq!(result["pending"][0]["open_age_ms"], Value::Null);
    assert_eq!(
        result["pending"][0]["first_participant_access"]["operation"],
        "coord.work.publish_output"
    );
    assert_eq!(result["coverage"]["root_revisions"]["complete"], false);
    work["version"] = json!(11);
    work["claim_generation"] = json!(5);
    work["assignee"] = json!({"kind":"agent","id":"replacement"});
    revision(&conn, &work, "selector", "reassign", 400);
    let replacement = assignment(&work).unwrap();
    assert_ne!(replacement["key"], original["key"]);
    let result = page(
        &conn,
        "room",
        "selected",
        "work-test",
        PageOptions {
            after: "",
            limit: 50,
            stale: false,
        },
        500,
        &[replacement],
    )
    .unwrap();
    assert_eq!(result["pending"][0]["ready_at"], 400);
    assert_eq!(
        result["pending"][0]["first_participant_access"],
        Value::Null
    );
    assert_eq!(
        result["events"][1]["ended_handoff"]["action"]["key"],
        original["key"]
    );
}

#[test]
fn stale_cutoff_includes_receipts_and_cannot_be_extended_by_a_cursor() {
    let conn = Connection::open_in_memory().unwrap();
    fixture(&conn);
    let work = work();
    revision(&conn, &work, "selector", "create", 100);
    let action = assignment(&work).unwrap();
    let key = action["key"].as_str().unwrap();
    let received = json!({"action":{"key":key,"kind":"execute_work","work_id":"work-test",
        "work_version":1,"claim_generation":0,"target_generation":0,"requires_action":true},"operation_id":key});
    conn.execute("INSERT INTO coord_operations VALUES('agent','worker','coord.work.receive_action',?1,'hash','success',?2,200)",params![key,received.to_string()]).unwrap();
    let first = page(
        &conn,
        "room",
        "selected",
        "work-test",
        PageOptions {
            after: "",
            limit: 1,
            stale: false,
        },
        500,
        std::slice::from_ref(&action),
    )
    .unwrap();
    let stale = page(
        &conn,
        "room",
        "selected",
        "work-test",
        PageOptions {
            after: first["next_after"].as_str().unwrap(),
            limit: 1,
            stale: true,
        },
        900,
        &[action],
    )
    .unwrap();
    assert_eq!(stale["observed_at"], 200);
    assert_eq!(stale["pending"][0]["action_received_at"], 200);
    assert_eq!(stale["pending"][0]["open_age_ms"], 100);
    assert_eq!(
        stale["pending"][0]["receipt_observer"],
        json!({"kind":"agent","id":"worker"})
    );
    assert!(stale["pending"][0].get("supervisor_received_at").is_none());
    assert_eq!(stale["events"][0]["source"], "receipt");
    let oversized_name = "x".repeat(65536);
    let failure = page(
        &conn,
        "room",
        &oversized_name,
        "work-test",
        PageOptions {
            after: "",
            limit: 1,
            stale: false,
        },
        900,
        &[],
    )
    .unwrap_err();
    assert_eq!(failure.0, 503);
    assert!(failure.1.contains("byte budget"));
}
