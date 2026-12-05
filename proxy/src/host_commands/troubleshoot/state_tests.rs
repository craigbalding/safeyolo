use super::*;
use std::fs;

#[tokio::test]
async fn follow_recorded_approval_to_activity_and_flow_while_admin_is_offline() {
    let root = tempfile::tempdir().unwrap();
    let config = root.path().join("config.toml");
    fs::write(&config,"policy_file='policy.toml'\naudit_log_path='audit.jsonl'\nflow_store_db_path='flows.db'\ndata_dir='data'\n").unwrap();
    host_platform::in_config(config, verify(root.path())).await;
}

async fn verify(root: &std::path::Path) {
    let agent_id = "ag-11111111111111111111111111111111";
    let request = "req-11111111111111111111111111111111";
    let secret = "private-canary-never-share";
    let policy_path = root.join("policy.toml");
    fs::write(
        &policy_path,
        format!("[agents.adviser]\nagent_id='{agent_id}'\nfolder='/{secret}'\n[agents.\"gate:proof\"]\negress='allow'\n"),
    )
    .unwrap();
    let policy = crate::policy::Policy::from_native_path(&policy_path).unwrap();
    let database = root.join("data/approvals.sqlite3");
    let store = pending::Store::new(database.clone());
    let missing = answer("read approvals").await;
    assert_eq!(missing["status"], "unavailable");
    assert!(!database.exists());
    let inventory = answer("read agents").await;
    assert_eq!(inventory["data"].as_array().unwrap().len(), 1);
    let agent_ref = inventory["data"][0]["reference"].as_str().unwrap();
    let agent = answer(&format!("read {agent_ref}")).await;
    assert_eq!(agent["data"]["agent_id"], agent_id);
    assert!(!agent.to_string().contains(secret));
    assert_eq!(answer("read policy/support").await["data"], json!([]));
    store.initialize().unwrap();
    assert_eq!(answer("read approvals").await["data"], json!([]));
    let action = json!({"kind":"network_allow","agent":"adviser","agent_id":agent_id,"host":"owned.example","port":443,"network_action":"request"});
    let authority = pending::Authority {
        revision: pending::revision(&policy, &action).unwrap(),
        action,
        method: "GET".into(),
        scheme: "https".into(),
        port: Some(443),
        resource_digest: pending::digest(&json!(443)),
        options: vec![pending::OptionScope {
            id: "persistent".into(),
            effect: secret.into(),
            session_id: None,
            parameters: Value::Null,
        }],
        expires_at: None,
        credential_bindings: Default::default(),
    };
    let record = store.submit(authority, request, &policy).unwrap();
    let conn = rusqlite::Connection::open(&database).unwrap();
    conn.execute(
        "UPDATE approvals SET record=json_set(record,'$.untrusted_reason_text',?1)",
        [secret],
    )
    .unwrap();
    for (saved, expected) in [
        (secret, "unknown"),
        ("unresolved", "unresolved"),
        ("pending", "pending"),
    ] {
        conn.execute(
            "UPDATE approvals SET record=json_set(record,'$.status',?1)",
            [saved],
        )
        .unwrap();
        assert_eq!(
            answer("read approvals").await["data"][0]["recorded_status"],
            expected
        );
    }
    let approvals = answer(&format!("read approvals/{}", record.approval_id)).await;
    let approval = &approvals["data"][0];
    assert_eq!(approval["recorded_status"], "pending");
    assert_eq!(
        approval["sensitive_references"].as_array().unwrap().len(),
        1
    );
    assert!(!approvals.to_string().contains(secret));
    let instance = "sy-12345678901234567890123456789012";
    fs::write(root.join("data/instance_id"), instance).unwrap();
    let launch = "launch-11111111111111111111111111111111";
    let directory = root.join("agents/adviser");
    fs::create_dir_all(&directory).unwrap();
    let launch_path = directory.join("current-launch.json");
    fs::write(
        &launch_path,
        json!({"agent_id":agent_id,"name":"adviser","launch_id":secret}).to_string(),
    )
    .unwrap();
    assert_eq!(
        answer(&format!("read {agent_ref}")).await["data"]["recorded_launch"]["status"],
        "unavailable"
    );
    fs::write(
        &launch_path,
        json!({"agent_id":agent_id,"name":"adviser","launch_id":launch,"state":secret}).to_string(),
    )
    .unwrap();
    let agent = answer(&format!("read {agent_ref}")).await;
    assert_eq!(agent["data"]["recorded_launch"]["state"], "unknown");
    assert!(
        agent["data"]["references"]
            .as_array()
            .unwrap()
            .contains(&json!(format!("activity/{launch}")))
    );
    fs::write(
        directory.join("runtime.json"),
        json!({"agent_id":"ag-other","name":"adviser","run_id":secret}).to_string(),
    )
    .unwrap();
    assert_eq!(
        answer(&format!("read {agent_ref}")).await["status"],
        "stale"
    );
    let selected = host_agents::saved_inventory().unwrap().remove(0);
    crate::host_lifecycle::record_launch_started(&selected, launch);
    let launch_events = answer(&format!("read activity/{launch}")).await;
    assert!(
        launch_events["data"]["records"][0]["references"]
            .as_array()
            .unwrap()
            .contains(&json!(agent_ref))
    );
    let event = json!({"schema_version":crate::audit::SCHEMA_VERSION,"kind":"security","event":"security.example",
        "severity":"low","ts":"2026-01-01T00:00:00Z","summary":secret,"details":{"private":secret, "sandbox_run":{"agent_id":agent_id},"instance_id":instance,"runtime_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
        "decision":"require_approval","request_id":request});
    let mut restarted = event.clone();
    restarted["details"]["runtime_id"] = json!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    let mut foreign = event.clone();
    foreign["details"]["instance_id"] = json!("sy-22222222222222222222222222222222");
    fs::write(
        root.join("audit.jsonl"),
        format!("{event}\n{foreign}\n{restarted}\n"),
    )
    .unwrap();
    let activity_ref = approval["references"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .find(|r| r.starts_with("activity/"))
        .unwrap();
    let events = answer(&format!("read {activity_ref}")).await;
    assert_eq!(
        events["data"]["records"][0]["decision"], "require_approval",
        "{events}"
    );
    assert!(!events.to_string().contains(secret));
    let rows = events["data"]["records"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_ne!(rows[0]["runtime_id"], rows[1]["runtime_id"]);
    assert_eq!(
        answer("read activity").await["data"]["records"][1]["references"],
        json!([])
    );
    let audit_path = root.join("audit.jsonl");
    fs::write(
        &audit_path,
        format!("{event}\n").repeat(PAGE_SIZE as usize + 1),
    )
    .unwrap();
    let first = answer("read activity").await;
    assert_eq!(
        first["data"]["records"].as_array().unwrap().len(),
        PAGE_SIZE as usize
    );
    let next = format!("read {}", first["next_reference"].as_str().unwrap());
    assert_eq!(
        answer(&next).await["data"]["records"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    fs::write(&audit_path, "").unwrap();
    assert_eq!(answer(&next).await["data"]["coverage"], "stale");
    fs::remove_file(&audit_path).unwrap();
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&audit_path)
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(answer("read activity").await["status"], "unavailable");
    let flow_path = root.join("flows.db");
    let _store = crate::flow_store::FlowStore::open(&flow_path, Default::default()).unwrap();
    let conn = rusqlite::Connection::open(&flow_path).unwrap();
    conn.execute("INSERT INTO flows(request_id, ts_start, engagement_id, flow_state, host, full_url, status_code, request_body_stored, request_body_blob) VALUES (?1,1,'test','completed','example',?2,403,1,?3)",
                rusqlite::params![request,secret,secret.as_bytes()]).unwrap();
    let flows = answer(&format!("read flows/{request}")).await;
    assert_eq!(flows["data"][0]["status_code"], 403, "{flows}");
    assert!(!flows.to_string().contains(secret));
    for i in 0..PAGE_SIZE {
        conn.execute("INSERT INTO flows(request_id, ts_start, engagement_id, flow_state, host) VALUES (?1,1,'test','completed','example')", [format!("req-{i:032x}")]).unwrap();
    }
    let first = answer("read flows").await;
    let next = format!("read {}", first["next_reference"].as_str().unwrap());
    assert_eq!(answer(&next).await["data"].as_array().unwrap().len(), 1);
    let private = flows["data"][0]["sensitive_references"][0]
        .as_str()
        .unwrap();
    assert!(
        answer(&format!("read {private}"))
            .await
            .get("error")
            .is_some()
    );
}
