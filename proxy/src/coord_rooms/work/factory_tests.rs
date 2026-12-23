use super::*;

pub(super) async fn approved() -> (tempfile::TempDir, Connection, Value) {
    let root = fixture();
    fs::write(
        root.path().join("policy.toml"),
        "[agents.alice]\nagent_id='alice'\n[agents.bob]\nagent_id='bob'\n",
    )
    .unwrap();
    fs::write(
        root.path().join("role.md"),
        "Use native assigned work and independently inspect its exact output.\n",
    )
    .unwrap();
    let source = root.path().join("factory.toml");
    fs::write(
        &source,
        r#"schema="safeyolo.factory/v1"
name="native"
room="owned"
[roles.producer]
agent="alice"
contract="role.md"
[roles.reviewer]
agent="bob"
contract="role.md"
[operator_input]
to="reviewer"
types=["DIRECTION"]
[work]
creators=["producer"]
authorities=["reviewer"]
deciders=["reviewer"]
independent=true
[[work.checks]]
reviewer="reviewer"
criterion="Independently inspect the exact retained output"
independent=true
"#,
    )
    .unwrap();
    crate::factory::run(
        &root.path().join("config.toml"),
        &[
            "approve".into(),
            source.to_str().unwrap().into(),
            "--yes".into(),
        ],
    )
    .await
    .unwrap();
    let id = fs::read_to_string(root.path().join("factories/native/approved")).unwrap();
    let reference = json!({"name":"native","snapshot_id":id.trim()});
    let conn = db(&root);
    (root, conn, reference)
}

fn submit(
    root: &std::path::Path,
    conn: &mut Connection,
    actor: Actor<'_>,
    value: Value,
    op: &str,
) -> Result<Value, WorkError> {
    mutate(
        Some((root, &root.join("policy.toml"))),
        conn,
        "owned",
        actor,
        serde_json::from_value(value).unwrap(),
        Some(op),
    )
}
fn input(work: &Value, action: &str) -> Value {
    json!({"action":action,"work_id":work["work_id"],"expected_version":work["version"],"expected_generation":work["claim_generation"]})
}
fn publication(work: &Value) -> Value {
    let mut v = input(work, "publish_output");
    v["expected_target_generation"] = work["target_generation"].clone();
    v["target_ref"] = json!("urn:sha256:retained");
    v["execution_outcome"] = json!("succeeded");
    v["summary"] = json!("Retained artifact before publishing");
    v
}

#[tokio::test]
async fn online_factory_selection_keeps_active_identities_until_activation() {
    let (root, conn, reference) = approved().await;
    let path = root.path().join("policy.toml");
    let original = fs::read_to_string(&path).unwrap();
    let mut config: crate::Config = serde_json::from_value(json!({
        "native_product":true, "policy_file":path, "data_dir":root.path().join("data"),
        "listeners":[], "admin_port":0, "audit_log_path":root.path().join("audit.jsonl"),
        "readiness_file":root.path().join("ready.json"),
        "flow_store_enabled":false, "circuit_breaker_enabled":false
    }))
    .unwrap();
    config.native_config_dir = Some(root.path().to_owned());
    let mut proxy = crate::Proxy::start(config).await.unwrap();

    // Saving an invalid document cannot change the approved role identities.
    fs::write(&path, "[invalid").unwrap();
    assert!(proxy.reload_policy_if_changed().await.is_err());
    let created = automatic::mutate(
        &proxy.runtime,
        root.path(),
        "owned",
        Actor::Operator,
        serde_json::from_value(
            json!({"action":"create","title":"Active factory identities","factory":reference}),
        )
        .unwrap(),
        Some("active-factory-identities"),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        created["work"]["factory"]["checks"][0]["reviewer"]["id"],
        "bob"
    );

    // A successful activation changes the same role's configured durable ID.
    conn.execute("INSERT INTO memberships(room_id,principal_kind,principal_id,permissions,granted_at) VALUES('rm-owned','agent','new-reviewer','send,receive',2)", []).unwrap();
    fs::write(
        &path,
        original.replace("agent_id='bob'", "agent_id='new-reviewer'"),
    )
    .unwrap();
    assert!(proxy.reload_policy_if_changed().await.unwrap());
    let created = automatic::mutate(
        &proxy.runtime,
        root.path(),
        "owned",
        Actor::Operator,
        serde_json::from_value(
            json!({"action":"create","title":"Activated factory identities","factory":reference}),
        )
        .unwrap(),
        Some("activated-factory-identities"),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        created["work"]["factory"]["checks"][0]["reviewer"]["id"],
        "new-reviewer"
    );
    // Offline administration still deliberately loads the selected saved policy.
    assert_eq!(
        automatic::configuration(Some((root.path(), &path)), None)
            .unwrap()
            .policy
            .unwrap()
            .evidence_agent_id("bob"),
        Some("new-reviewer")
    );
    proxy.shutdown().await;
}

#[tokio::test]
async fn selected_context_preserves_factory_check_regeneration_and_authority() {
    let (root, mut conn, reference) = approved().await;
    let work = submit(
        root.path(),
        &mut conn,
        Actor::Agent("alice"),
        json!({"action":"create","title":"Assess a room","factory":reference}),
        "context-factory",
    )
    .unwrap()["work"]
        .clone();
    let bytes = br#"{"schema":"safeyolo.record-set/v1","records":[{"id":"intent","type":"safeyolo.work-context/v1","data":{"outcome":"Assess a room","criteria":[{"id":"available","requirement":"Assess availability"}],"profile":null}}]}"#;
    let mut selection = input(&work, "select_context");
    selection["context"] = json!(context::Input::from_bytes(
        "planning".into(),
        "intent".into(),
        bytes
    ));
    selection["expected_context_generation"] = json!(0);
    selection["reason"] = json!("Select the agreed request");
    assert_eq!(
        submit(
            root.path(),
            &mut conn,
            Actor::Agent("alice"),
            selection.clone(),
            "producer-select"
        )
        .unwrap_err()
        .0,
        403
    );
    let work = submit(
        root.path(),
        &mut conn,
        Actor::Agent("bob"),
        selection,
        "select-context",
    )
    .unwrap()["work"]
        .clone();
    let work = submit(
        root.path(),
        &mut conn,
        Actor::Agent("alice"),
        input(&work, "claim"),
        "claim-context",
    )
    .unwrap()["work"]
        .clone();
    let mut output = publication(&work);
    output["expected_context_generation"] = json!(1);
    let saved = submit(
        root.path(),
        &mut conn,
        Actor::Agent("alice"),
        output.clone(),
        "publish-context",
    )
    .unwrap();
    assert_eq!(
        submit(
            root.path(),
            &mut conn,
            Actor::Agent("alice"),
            output,
            "publish-context"
        )
        .unwrap(),
        saved
    );
    let check = required_check(&mut conn, &saved["work"]);
    assert_eq!(
        check["check"]["subject"]["context"],
        saved["work"]["output"]["context"]
    );
    assert_eq!(
        saved["work"]["factory"]["current_checks"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let mut output = publication(&saved["work"]);
    output["expected_context_generation"] = json!(1);
    let corrected = submit(
        root.path(),
        &mut conn,
        Actor::Agent("alice"),
        output,
        "correct-context",
    )
    .unwrap()["work"]
        .clone();
    assert_ne!(
        corrected["factory"]["current_checks"],
        saved["work"]["factory"]["current_checks"]
    );
    assert_eq!(
        required_check(&mut conn, &corrected)["check"]["subject"]["context"]["generation"],
        1
    );
}
fn required_check(conn: &mut Connection, work: &Value) -> Value {
    read(
        conn,
        "owned",
        Actor::Operator,
        work["factory"]["current_checks"][0].as_str().unwrap(),
    )
    .unwrap()
}
fn requirements(work: &Value) -> Value {
    let r = &work["acceptance_requirements"];
    let mut v = input(work, "set_requirements");
    v["expected_requirements_version"] = r["version"].clone();
    v["authorities"] = r["authorities"].clone();
    v["deciders"] = r["deciders"].clone();
    v["independent"] = r["independent"].clone();
    v["checks"] = json!([]);
    v["challenges"] = json!([]);
    v["reason"] = json!("Explicit authorized policy amendment");
    v
}

#[tokio::test]
async fn selected_identities_use_the_callers_configured_policy_not_a_default_file() {
    let (root, mut conn, reference) = approved().await;
    let configured = root.path().join("review-identities.toml");
    fs::rename(root.path().join("policy.toml"), &configured).unwrap();
    fs::write(
        root.path().join("policy.toml"),
        "[agents.bob]\nagent_id='wrong-default-id'\n",
    )
    .unwrap();
    fs::rename(
        root.path().join("config.toml"),
        root.path().join("custom-config.toml"),
    )
    .unwrap();
    let receipt = mutate(
        Some((root.path(), &configured)),
        &mut conn,
        "owned",
        Actor::Operator,
        serde_json::from_value(
            json!({"action":"create","title":"Configured identity authority","factory":reference}),
        )
        .unwrap(),
        Some("configured-policy"),
    )
    .unwrap();
    assert_eq!(
        receipt["work"]["acceptance_requirements"]["deciders"][0]["id"],
        "bob"
    );
    assert_eq!(
        receipt["work"]["factory"]["checks"][0]["reviewer"]["id"],
        "bob"
    );
}

#[tokio::test]
async fn approved_factory_policy_is_native_and_publication_replay_creates_one_required_check() {
    let (root, mut conn, reference) = approved().await;
    let create = json!({"action":"create","title":"Factory output","factory":reference,"assignee":{"kind":"agent","id":"alice"}});
    assert_eq!(
        submit(
            root.path(),
            &mut conn,
            Actor::Agent("bob"),
            create.clone(),
            "wrong-creator"
        )
        .unwrap_err()
        .0,
        403
    );
    let work = submit(
        root.path(),
        &mut conn,
        Actor::Agent("alice"),
        create.clone(),
        "create",
    )
    .unwrap()["work"]
        .clone();
    assert_eq!(work["factory"]["reference"], reference);
    assert_eq!(
        work["acceptance_requirements"]["authorities"],
        json!([{"kind":"agent","id":"bob"}])
    );
    assert_eq!(
        submit(
            root.path(),
            &mut conn,
            Actor::Agent("alice"),
            requirements(&work),
            "relax"
        )
        .unwrap_err()
        .0,
        403
    );
    let work =
        change(&mut conn, Actor::Agent("alice"), "claim", &work, "claim").unwrap()["work"].clone();
    let publish = publication(&work);
    let receipt = submit(
        root.path(),
        &mut conn,
        Actor::Agent("alice"),
        publish.clone(),
        "publish",
    )
    .unwrap();
    let before = counts(&conn);
    assert_eq!(
        submit(
            root.path(),
            &mut conn,
            Actor::Agent("alice"),
            publish,
            "publish"
        )
        .unwrap(),
        receipt
    );
    assert_eq!(counts(&conn), before);
    let work = &receipt["work"];
    let check = required_check(&mut conn, work);
    assert_eq!(check["check"]["subject"]["producer"]["id"], "alice");
    assert_eq!(check["check"]["subject"]["work_version"], work["version"]);
    assert_eq!(
        check["check"]["subject"]["reference"]["target_generation"],
        1
    );
    assert_eq!(
        work["acceptance_requirements"]["checks"][0]["work_id"],
        check["work_id"]
    );
    let mut approve = input(work, "decide_acceptance");
    approve["expected_requirements_version"] = work["acceptance_requirements"]["version"].clone();
    approve["expected_target_generation"] = json!(1);
    approve["verdict"] = json!("approve");
    approve["summary"] = json!("Attempted before the check");
    assert_eq!(
        submit(
            root.path(),
            &mut conn,
            Actor::Agent("bob"),
            approve,
            "early"
        )
        .unwrap_err()
        .0,
        409
    );
    let correction = submit(
        root.path(),
        &mut conn,
        Actor::Agent("alice"),
        publication(work),
        "correction",
    )
    .unwrap()["work"]
        .clone();
    let new_check = required_check(&mut conn, &correction);
    assert_ne!(new_check["work_id"], check["work_id"]);
    assert_eq!(
        correction["acceptance_requirements"]["checks"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        new_check["check"]["subject"]["reference"]["target_generation"],
        2
    );
    let mut delegation = requirements(&correction);
    delegation["authorities"] = json!([{"kind":"agent","id":"alice"}]);
    let delegated = submit(
        root.path(),
        &mut conn,
        Actor::Agent("bob"),
        delegation,
        "delegate",
    )
    .unwrap()["work"]
        .clone();
    assert!(
        submit(
            root.path(),
            &mut conn,
            Actor::Agent("alice"),
            requirements(&delegated),
            "authorized-worker-amendment"
        )
        .is_ok()
    );
    assert_eq!(
        read(
            &mut conn,
            "owned",
            Actor::Operator,
            check["work_id"].as_str().unwrap()
        )
        .unwrap()["check"]["subject"]["reference"]["target_generation"],
        1
    );
    // Old accepted create receipts remain recoverable after approval changes.
    fs::write(
        root.path().join("factories/native/approved"),
        format!("{}\n", "0".repeat(64)),
    )
    .unwrap();
    assert_eq!(
        submit(
            root.path(),
            &mut conn,
            Actor::Agent("alice"),
            create.clone(),
            "create"
        )
        .unwrap()["work"]["work_id"],
        work["work_id"]
    );
    assert!(
        submit(
            root.path(),
            &mut conn,
            Actor::Agent("alice"),
            create,
            "new-after-change"
        )
        .is_err()
    );
}

#[tokio::test]
async fn replacement_preserves_explicit_required_checks_and_open_challenges() {
    let (root, mut conn, reference) = approved().await;
    let work = submit(
        root.path(),
        &mut conn,
        Actor::Operator,
        json!({"action":"create","title":"Preserve selected obligations","factory":reference}),
        "create",
    )
    .unwrap()["work"]
        .clone();
    let work =
        change(&mut conn, Actor::Agent("alice"), "claim", &work, "claim").unwrap()["work"].clone();
    let work = submit(
        root.path(),
        &mut conn,
        Actor::Agent("alice"),
        publication(&work),
        "publish",
    )
    .unwrap()["work"]
        .clone();
    let generated = required_check(&mut conn, &work);
    let subject = json!({"kind":"output","work_id":work["work_id"],"target_generation":1});
    let additional = submit(root.path(), &mut conn, Actor::Agent("bob"),
        json!({"action":"request_check","subject":subject,"criterion":"An explicitly selected additional check",
            "reviewer":{"kind":"agent","id":"bob"},"independent":true}), "additional")
        .unwrap()["work"].clone();
    let challenge = submit(
        root.path(),
        &mut conn,
        Actor::Agent("bob"),
        json!({"action":"raise_challenge","subject":subject,"assertion":"An unresolved omission",
            "grounds":"Retained evidence","responder":{"kind":"agent","id":"alice"},
            "deciders":[{"kind":"agent","id":"bob"}],"independent":true}),
        "objection",
    )
    .unwrap()["work"]
        .clone();
    let mut selected = requirements(&work);
    selected["checks"] = json!([
        {"work_id":generated["work_id"],"version":generated["version"]},
        {"work_id":additional["work_id"],"version":additional["version"]}]);
    selected["challenges"] =
        json!([{ "work_id":challenge["work_id"],"version":challenge["version"]}]);
    let work = submit(
        root.path(),
        &mut conn,
        Actor::Agent("bob"),
        selected,
        "select",
    )
    .unwrap()["work"]
        .clone();
    let mut work = work;
    for (index, outcome) in ["failed", "uncertain", "succeeded"].into_iter().enumerate() {
        let mut publish = publication(&work);
        publish["execution_outcome"] = json!(outcome);
        work = submit(
            root.path(),
            &mut conn,
            Actor::Agent("alice"),
            publish,
            &format!("correct-{outcome}"),
        )
        .unwrap()["work"]
            .clone();
        let checks = work["acceptance_requirements"]["checks"]
            .as_array()
            .unwrap();
        assert_eq!(checks.len(), if outcome == "succeeded" { 2 } else { 1 });
        assert!(checks.iter().any(|c| c["work_id"] == additional["work_id"]));
        assert!(!checks.iter().any(|c| c["work_id"] == generated["work_id"]));
        assert_eq!(
            work["acceptance_requirements"]["challenges"][0]["work_id"],
            challenge["work_id"]
        );
        let retained = read(
            &mut conn,
            "owned",
            Actor::Operator,
            challenge["work_id"].as_str().unwrap(),
        )
        .unwrap();
        assert!(retained["challenge"]["disposition"].is_null());
        assert_eq!(
            retained["challenge"]["subject"]["reference"]["target_generation"],
            1
        );
        if outcome == "succeeded" {
            assert_eq!(
                required_check(&mut conn, &work)["check"]["subject"]["reference"]["target_generation"],
                index + 2
            );
        } else {
            assert_eq!(work["factory"]["current_checks"], json!([]));
        }
    }
}

#[tokio::test]
async fn factory_publication_rolls_back_child_checks_and_concurrent_replay_is_one_operation() {
    let (root, mut conn, reference) = approved().await;
    let work = submit(
        root.path(),
        &mut conn,
        Actor::Operator,
        json!({"action":"create","title":"Atomic policy","factory":reference}),
        "create",
    )
    .unwrap()["work"]
        .clone();
    let work =
        change(&mut conn, Actor::Agent("alice"), "claim", &work, "claim").unwrap()["work"].clone();
    let before = counts(&conn);
    // Fail after a required child and its attention were staged, before root commit.
    conn.execute_batch("CREATE TRIGGER fail_root BEFORE INSERT ON coord_work_revisions WHEN json_extract(NEW.document_json,'$.output') IS NOT NULL BEGIN SELECT RAISE(ABORT,'injected root failure'); END;").unwrap();
    assert!(
        submit(
            root.path(),
            &mut conn,
            Actor::Agent("alice"),
            publication(&work),
            "publish"
        )
        .is_err()
    );
    assert_eq!(counts(&conn), before);
    conn.execute_batch("DROP TRIGGER fail_root").unwrap();
    let gate = Arc::new(Barrier::new(2));
    let outcomes = std::thread::scope(|scope| {
        (0..2)
            .map(|_| {
                let gate = gate.clone();
                let root = &root;
                let work = &work;
                scope.spawn(move || {
                    let mut conn = db(root);
                    gate.wait();
                    submit(
                        root.path(),
                        &mut conn,
                        Actor::Agent("alice"),
                        publication(work),
                        "publish",
                    )
                    .unwrap()
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(outcomes[0], outcomes[1]);
    assert_eq!(
        counts(&conn)[0] - before[0],
        1,
        "one required child; no duplicate task"
    );
}

#[tokio::test]
async fn unavailable_or_ineligible_selected_reviewer_does_not_block_retaining_a_correction() {
    let (root, mut conn, reference) = approved().await;
    let work = submit(
        root.path(),
        &mut conn,
        Actor::Operator,
        json!({"action":"create","title":"Retain despite reviewer recovery","factory":reference}),
        "create",
    )
    .unwrap()["work"]
        .clone();
    let work =
        change(&mut conn, Actor::Agent("bob"), "claim", &work, "claim").unwrap()["work"].clone();
    let work = submit(
        root.path(),
        &mut conn,
        Actor::Agent("bob"),
        publication(&work),
        "publish",
    )
    .unwrap()["work"]
        .clone();
    let check = required_check(&mut conn, &work);
    assert_eq!(
        change(
            &mut conn,
            Actor::Agent("bob"),
            "claim",
            &check,
            "self-review"
        )
        .unwrap_err()
        .0,
        403
    );
    assert!(
        actions::read(
            &mut conn,
            "owned",
            Actor::Agent("bob"),
            check["work_id"].as_str().unwrap(),
            false
        )
        .unwrap()["actions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["kind"] != "answer_check")
    );
    assert_eq!(
        read(
            &mut conn,
            "owned",
            Actor::Operator,
            work["work_id"].as_str().unwrap()
        )
        .unwrap()["acceptance_status"]["obligations"][0]["status"],
        "ineligible_reviewer"
    );
    let work=submit(root.path(),&mut conn,Actor::Operator,json!({"action":"reassign","work_id":work["work_id"],"expected_version":work["version"],"expected_generation":work["claim_generation"],"agent_id":"alice"}),"recover-producer").unwrap()["work"].clone();
    conn.execute("DELETE FROM memberships WHERE principal_id='bob'", [])
        .unwrap();
    let work = submit(
        root.path(),
        &mut conn,
        Actor::Agent("alice"),
        publication(&work),
        "retained-correction",
    )
    .unwrap()["work"]
        .clone();
    assert_eq!(work["target_generation"], 2);
    assert_eq!(
        required_check(&mut conn, &work)["check"]["reviewer"]["id"],
        "bob"
    );
    assert_eq!(work["output"]["producer"]["id"], "alice");
}

#[tokio::test]
async fn blocked_or_failed_factory_publication_skips_auto_check_and_blocks_approval() {
    let (root, mut conn, reference) = approved().await;
    let create = json!({
        "action": "create",
        "title": "Blocked factory execution",
        "factory": reference,
        "assignee": {"kind": "agent", "id": "alice"},
    });
    // Distinct coordinator (Operator) creates the work; producer (alice) executes it.
    let work =
        submit(root.path(), &mut conn, Actor::Operator, create, "create").unwrap()["work"].clone();
    let work =
        change(&mut conn, Actor::Agent("alice"), "claim", &work, "claim").unwrap()["work"].clone();

    let mut work = work;
    for (index, outcome) in ["failed", "uncertain"].into_iter().enumerate() {
        let mut publish = publication(&work);
        publish["execution_outcome"] = json!(outcome);
        publish["summary"] = json!(format!("Blocked with {outcome} outcome"));
        let op = format!("publish-{outcome}-{index}");
        let receipt = submit(
            root.path(),
            &mut conn,
            Actor::Agent("alice"),
            publish.clone(),
            &op,
        )
        .unwrap();
        // Exact replay is idempotent without advancing version or target_generation.
        assert_eq!(
            submit(root.path(), &mut conn, Actor::Agent("alice"), publish, &op).unwrap(),
            receipt
        );
        work = receipt["work"].clone();

        // No automatic reviewer check is generated for Failed or Uncertain outcomes.
        assert_eq!(work["acceptance_requirements"]["checks"], json!([]));
        assert_eq!(work["factory"]["current_checks"], json!([]));

        let status = read(
            &mut conn,
            "owned",
            Actor::Operator,
            work["work_id"].as_str().unwrap(),
        )
        .unwrap()["acceptance_status"]
            .clone();
        assert_eq!(status["state"], "pending");
        assert_eq!(status["reason"], "execution_not_succeeded");

        // Reviewer ("bob") gets neither answer_check nor decide_acceptance.
        let bob_actions = actions::read(
            &mut conn,
            "owned",
            Actor::Agent("bob"),
            work["work_id"].as_str().unwrap(),
            false,
        )
        .unwrap()["actions"]
            .as_array()
            .unwrap()
            .clone();
        assert!(
            bob_actions
                .iter()
                .all(|a| a["kind"] != "decide_acceptance" && a["kind"] != "answer_check"),
            "unexpected reviewer actions on {outcome}: {bob_actions:?}"
        );

        // Distinct coordinator (Operator) receives output_published and acceptance_changed.
        let coordinator_actions = actions::read(
            &mut conn,
            "owned",
            Actor::Operator,
            work["work_id"].as_str().unwrap(),
            false,
        )
        .unwrap()["actions"]
            .as_array()
            .unwrap()
            .clone();
        assert!(
            coordinator_actions
                .iter()
                .any(|a| a["kind"] == "output_published")
        );
        assert!(
            coordinator_actions
                .iter()
                .any(|a| a["kind"] == "acceptance_changed")
        );

        // Direct approval attempt is rejected with 409 Conflict.
        let mut approve = input(&work, "decide_acceptance");
        approve["expected_requirements_version"] =
            work["acceptance_requirements"]["version"].clone();
        approve["expected_target_generation"] = work["target_generation"].clone();
        approve["verdict"] = json!("approve");
        approve["summary"] = json!("Attempted approval on blocked output");
        assert_eq!(
            submit(
                root.path(),
                &mut conn,
                Actor::Agent("bob"),
                approve,
                &format!("approve-{outcome}-{index}"),
            )
            .unwrap_err()
            .0,
            409
        );
    }

    // Completing the blocked claim delivers execution_finished to the distinct coordinator.
    let work = change(
        &mut conn,
        Actor::Agent("alice"),
        "complete",
        &work,
        "complete",
    )
    .unwrap()["work"]
        .clone();
    let coordinator_actions = actions::read(
        &mut conn,
        "owned",
        Actor::Operator,
        work["work_id"].as_str().unwrap(),
        false,
    )
    .unwrap()["actions"]
        .as_array()
        .unwrap()
        .clone();
    assert!(
        coordinator_actions
            .iter()
            .any(|a| a["kind"] == "execution_finished")
    );

    // Publishing a Succeeded output restores normal automatic reviewer check generation.
    let work = submit(
        root.path(),
        &mut conn,
        Actor::Agent("alice"),
        publication(&work),
        "publish-succeeded",
    )
    .unwrap()["work"]
        .clone();
    assert_eq!(work["target_generation"], 3);
    assert_eq!(
        work["acceptance_requirements"]["checks"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let check = required_check(&mut conn, &work);
    assert_eq!(check["check"]["reviewer"]["id"], "bob");
}

#[tokio::test]
async fn succeeded_to_failed_clears_factory_checks_preserves_explicit_and_handles_reject_abstain() {
    let (root, mut conn, reference) = approved().await;
    let create = json!({
        "action": "create",
        "title": "Succeeded then failed transition",
        "factory": reference,
        "assignee": {"kind": "agent", "id": "alice"},
    });
    let work =
        submit(root.path(), &mut conn, Actor::Operator, create, "create").unwrap()["work"].clone();
    let work =
        change(&mut conn, Actor::Agent("alice"), "claim", &work, "claim").unwrap()["work"].clone();

    // Gen 1: Succeeded publication creates factory check C1.
    let work = submit(
        root.path(),
        &mut conn,
        Actor::Agent("alice"),
        publication(&work),
        "publish-gen1",
    )
    .unwrap()["work"]
        .clone();
    let c1 = required_check(&mut conn, &work);
    let c1_id = c1["work_id"].as_str().unwrap().to_owned();

    // Add an explicit (non-factory) required check alongside C1.
    let subject = json!({"kind": "output", "work_id": work["work_id"], "target_generation": 1});
    let explicit_check = submit(
        root.path(),
        &mut conn,
        Actor::Agent("bob"),
        json!({
            "action": "request_check",
            "subject": subject,
            "criterion": "Explicit extra check",
            "reviewer": {"kind": "agent", "id": "bob"},
            "independent": true,
        }),
        "request-explicit-check",
    )
    .unwrap()["work"]
        .clone();
    let explicit_id = explicit_check["work_id"].as_str().unwrap().to_owned();
    let mut select_explicit = requirements(&work);
    select_explicit["checks"] = json!([
        {"work_id": c1["work_id"], "version": c1["version"]},
        {"work_id": explicit_check["work_id"], "version": explicit_check["version"]},
    ]);
    let work = submit(
        root.path(),
        &mut conn,
        Actor::Agent("bob"),
        select_explicit,
        "select-explicit",
    )
    .unwrap()["work"]
        .clone();

    // Satisfy both checks and approve Gen 1.
    for (chk, tag) in [(c1, "c1"), (explicit_check, "explicit")] {
        let claimed = change(
            &mut conn,
            Actor::Agent("bob"),
            "claim",
            &chk,
            &format!("claim-{tag}"),
        )
        .unwrap()["work"]
            .clone();
        let mut ans = input(&claimed, "answer_check");
        ans["verdict"] = json!("approve");
        ans["summary"] = json!("Approved");
        submit(
            root.path(),
            &mut conn,
            Actor::Agent("bob"),
            ans,
            &format!("answer-{tag}"),
        )
        .unwrap();
    }
    let mut approve_gen1 = input(&work, "decide_acceptance");
    approve_gen1["expected_requirements_version"] =
        work["acceptance_requirements"]["version"].clone();
    approve_gen1["expected_target_generation"] = json!(1);
    approve_gen1["verdict"] = json!("approve");
    approve_gen1["summary"] = json!("Approved gen 1");
    let work = submit(
        root.path(),
        &mut conn,
        Actor::Agent("bob"),
        approve_gen1,
        "approve-gen1",
    )
    .unwrap()["work"]
        .clone();
    let req_ver_before = work["acceptance_requirements"]["version"].as_i64().unwrap();

    // Gen 2: Failed publication clears factory check C1, keeps explicit check, bumps requirements version,
    // and invalidates Gen 1's approval. Replay must be idempotent.
    let mut fail_gen2 = publication(&work);
    fail_gen2["execution_outcome"] = json!("failed");
    fail_gen2["summary"] = json!("Blocked on missing host artifact");
    let gen2_receipt = submit(
        root.path(),
        &mut conn,
        Actor::Agent("alice"),
        fail_gen2.clone(),
        "publish-gen2-failed",
    )
    .unwrap();
    assert_eq!(
        submit(
            root.path(),
            &mut conn,
            Actor::Agent("alice"),
            fail_gen2,
            "publish-gen2-failed",
        )
        .unwrap(),
        gen2_receipt
    );
    let work = gen2_receipt["work"].clone();
    assert_eq!(work["target_generation"], 2);
    assert_eq!(work["factory"]["current_checks"], json!([]));
    assert_eq!(
        work["acceptance_requirements"]["version"].as_i64().unwrap(),
        req_ver_before + 1
    );
    let check_ids: Vec<&str> = work["acceptance_requirements"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["work_id"].as_str().unwrap())
        .collect();
    assert!(!check_ids.contains(&c1_id.as_str()));
    assert!(check_ids.contains(&explicit_id.as_str()));

    let status = read(
        &mut conn,
        "owned",
        Actor::Operator,
        work["work_id"].as_str().unwrap(),
    )
    .unwrap()["acceptance_status"]
        .clone();
    assert_eq!(status["state"], "pending");
    assert_eq!(status["reason"], "execution_not_succeeded");
    assert_eq!(status["decisions"][0]["current"], json!(false));

    // Abstain on Failed output succeeds and keeps pending/execution_not_succeeded.
    let mut abstain = input(&work, "decide_acceptance");
    abstain["expected_requirements_version"] = work["acceptance_requirements"]["version"].clone();
    abstain["expected_target_generation"] = json!(2);
    abstain["verdict"] = json!("abstain");
    abstain["summary"] = json!("Waiting for unblock");
    let work = submit(
        root.path(),
        &mut conn,
        Actor::Agent("bob"),
        abstain,
        "abstain-gen2",
    )
    .unwrap()["work"]
        .clone();
    let status = read(
        &mut conn,
        "owned",
        Actor::Operator,
        work["work_id"].as_str().unwrap(),
    )
    .unwrap()["acceptance_status"]
        .clone();
    assert_eq!(status["state"], "pending");
    assert_eq!(status["reason"], "execution_not_succeeded");

    // Explicit Reject on Failed output succeeds and transitions state to rejected.
    let mut reject = input(&work, "decide_acceptance");
    reject["expected_requirements_version"] = work["acceptance_requirements"]["version"].clone();
    reject["expected_target_generation"] = json!(2);
    reject["verdict"] = json!("reject");
    reject["summary"] = json!("Explicit rejection of failed output");
    let work = submit(
        root.path(),
        &mut conn,
        Actor::Agent("bob"),
        reject,
        "reject-gen2",
    )
    .unwrap()["work"]
        .clone();
    let status = read(
        &mut conn,
        "owned",
        Actor::Operator,
        work["work_id"].as_str().unwrap(),
    )
    .unwrap()["acceptance_status"]
        .clone();
    assert_eq!(status["state"], "rejected");
    assert_eq!(status["reason"], "eligible_decider_rejected");
}
