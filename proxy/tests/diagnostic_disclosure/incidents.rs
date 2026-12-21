//! Retained bytes cross the same real HTTP/disclosure boundary as other evidence.
use super::*;
use base64::Engine;

fn retain(f: &Fixture, id: &str, bytes: &[u8]) -> String {
    let directory = f
        .root
        .path()
        .join("data/vm-incidents")
        .join(WORKER_ID)
        .join("incidents")
        .join(id);
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join("incident-console.log"), bytes).unwrap();
    let sha = ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    fs::write(directory.join("incident.json"),json!({"instance_id":"sy-11111111111111111111111111111111","agent_id":WORKER_ID,
        "agent":"worker","run_id":RUN,"incident_id":id,"detected_at":timestamp(-10),"classification":"kernel_fault","phase":"retained",
        "boot_artifacts_sha256":{"kernel":"boot-kernel-before-replacement"},"artifacts":{"console":{"sha256":sha,"size":bytes.len(),"format":"raw console bytes","provenance":"host serial attachment; guest-authored contents"}}}).to_string()).unwrap();
    sha
}
fn selection(id: &str, sha: &str, grant: &str) -> Value {
    json!({"grant":grant,"subject_id":WORKER_ID,"run_id":RUN,"incident_id":id,"artifact":"console","expected_sha256":sha,"offset":0,"length":8})
}
async fn read(f: &Fixture, who: &str, input: Value) -> fixture::Reply {
    f.agent(who, "POST", "/support/diagnostics/artifact", Some(input))
        .await
}
async fn grant(
    f: &Fixture,
    operation: &str,
    subject: &str,
    snapshot: bool,
    incidents: bool,
) -> String {
    let mut input = request(operation, snapshot, vec![subject]);
    input["scope"]["audit"] = json!(false);
    input["scope"]["runtime"] = json!(!incidents);
    input["scope"]["incidents"] = json!(incidents);
    let pending = submit(f, input).await;
    let id = pending["approval_id"].as_str().unwrap();
    approve(f, id).await;
    id.into()
}

#[tokio::test]
async fn retained_vz_artifacts_need_outer_subject_scope_and_survive_requester_restart() {
    let f = Fixture::with_installed_settings().await;
    let mut backends = runs(&f);
    let id = "11111111111111111111111111111111";
    let bytes = b"preceding context\nOops: fault\n";
    let sha = retain(&f, id, bytes);
    let inspection = grant(&f, "inspection", "worker", false, false).await;
    assert_eq!(
        read(&f, "helper", selection(id, &sha, &inspection))
            .await
            .status,
        403,
        "runtime inspection disclosed raw outer-VM evidence"
    );
    let inner = grant(&f, "inner-only", "helper", false, true).await;
    assert_eq!(
        read(&f, "helper", selection(id, &sha, &inner)).await.status,
        403,
        "inner subject scope disclosed enclosing evidence"
    );
    let grant = grant(&f, "incident-read", "worker", false, true).await;
    let input = selection(id, &sha, &grant);
    let response = read(&f, "helper", input.clone()).await;
    assert_eq!(response.status, 200, "{}", response.json());
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(response.json()["data_base64"].as_str().unwrap())
            .unwrap(),
        &bytes[..8]
    );
    assert_eq!(response.json()["next_offset"], 8);
    let result = query(
        &f,
        json!({"grant":grant,"operation_id":"incident-index","filter":{"sources":["incidents"]}}),
    )
    .await;
    assert_eq!(result.status, 200, "{}", result.json());
    assert_eq!(
        result.json()["rows"][0]["record"]["details"]["incident"]["boot_artifacts_sha256"]["kernel"],
        "boot-kernel-before-replacement"
    );
    assert_eq!(read(&f, "peer", input.clone()).await.status, 403);
    let mut stale = input.clone();
    stale["run_id"] = json!("ffffffffffffffffffffffffffffffff");
    assert_eq!(read(&f, "helper", stale).await.status, 403);
    let mut wrong_hash = input.clone();
    wrong_hash["expected_sha256"] = json!("0".repeat(64));
    assert_eq!(read(&f, "helper", wrong_hash).await.status, 403);
    let mut traversal = input.clone();
    traversal["artifact"] = json!("../../data/admin_token");
    assert_eq!(read(&f, "helper", traversal).await.status, 403);
    // The same durable requester after a run change retains standing access.
    drop(backends.remove(0));
    let _new = controlled_runs::agent_run(
        f.root.path(),
        "helper",
        HELPER_ID,
        "fedcba9876543210fedcba9876543210",
    );
    assert_eq!(read(&f, "helper", input.clone()).await.status, 200);
    let path = f
        .root
        .path()
        .join("data/vm-incidents")
        .join(WORKER_ID)
        .join("incidents")
        .join(id)
        .join("incident-console.log");
    fs::write(&path, b"tampered bytes").unwrap();
    assert_eq!(
        read(&f, "helper", input.clone()).await.status,
        409,
        "altered bytes passed integrity verification"
    );
    fs::write(&path, bytes).unwrap();
    let mut changed = f.source().parse::<toml_edit::DocumentMut>().unwrap();
    changed["agents"]["worker"]["agent_id"] =
        toml_edit::value("ag-44444444444444444444444444444444");
    f.apply(&changed.to_string()).await;
    assert_eq!(
        read(&f, "helper", input).await.status,
        403,
        "recreated name inherited historical evidence authority"
    );
    f.stop().await;
}

#[tokio::test]
async fn retained_incident_snapshot_and_native_tool_bind_the_exact_artifact() {
    let f = Fixture::with_installed_settings().await;
    let _runs = runs(&f);
    let id = "22222222222222222222222222222222";
    let bytes = vec![0xab; 96 * 1024];
    let sha = retain(&f, id, &bytes);
    let grant = grant(&f, "incident-snapshot", "worker", true, true).await;
    let input = selection(id, &sha, &grant);
    assert_eq!(
        read(&f, "helper", input.clone()).await.status,
        409,
        "artifact read silently collected a new snapshot"
    );
    let frozen = query(
        &f,
        json!({"grant":grant,"operation_id":"freeze","filter":{"sources":["incidents"]}}),
    )
    .await;
    assert_eq!(frozen.status, 200, "{}", frozen.json());
    let revision = frozen.json()["applied_scope"]["acknowledgment"].clone();
    let client = safeyolo_proxy::coord_tools::Client {
        socket: Some(f.root.path().join("helper.sock")),
        token_file: f.root.path().join("data/agent_token"),
        home: None,
    };
    let mut whole_range = input.clone();
    whole_range["length"] = json!(65536);
    let output = client
        .call("read_diagnostic_artifact", &whole_range)
        .await
        .unwrap();
    assert_eq!(output["sha256"], sha);
    assert_eq!(output["incident_id"], id);
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(output["data_base64"].as_str().unwrap())
            .unwrap(),
        bytes[..65536]
    );
    let later = "33333333333333333333333333333333";
    let later_sha = retain(&f, later, b"new incident outside snapshot");
    assert_eq!(
        read(&f, "helper", selection(later, &later_sha, &grant))
            .await
            .status,
        403
    );
    assert_eq!(read(&f, "helper", input.clone()).await.status, 200);
    for entry in fs::read_dir(f.root.path().join("data/support-diagnostics")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "json") {
            continue;
        }
        let mut receipt: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        if receipt["grant"] == grant {
            receipt["retain_until"] = json!(0);
            fs::write(&path, serde_json::to_vec(&receipt).unwrap()).unwrap();
        }
    }
    assert_eq!(
        read(&f, "helper", input.clone()).await.status,
        409,
        "expired diagnostic snapshot disclosed retained incident bytes"
    );
    let response = f
        .admin(
            "POST",
            &format!("/admin/support-grants/{grant}/revoke"),
            Some(json!({"expected_revision":revision})),
        )
        .await;
    assert_eq!(response.status, 200, "{}", response.json());
    assert_eq!(read(&f, "helper", input).await.status, 403);
    f.stop().await;
}
