use super::*;

fn page(id: &str, age: i64) -> Value {
    json!({"schema_version":1,"ok":true,"status":"current","room_name":"selected","work_id":id,"observed_at":2000,
        "source":{"freshness":"current","recorder":"synthetic-fixture"},
        "current":{"title":"Selected Work","state":"claimed","version":2,"claim_generation":1,"target_generation":1,
            "target_ref":"https://github.com/o/r/pull/1/commits/abc","acceptance_status":{"state":"accepted"}},
        "pending":[{"action":{"kind":"answer_check","participant":{"id":"PRIVATE-ACTOR"},"work_id":id},"open_age_ms":age,
            "cause":{"status":"observed","source":"protected_host_supervisor","kind":"checkpoint_capacity","blocking_work":{"room_name":"private-room","work_id":"PRIVATE-BLOCKER"}}}],
        "events":[{"work_id":id,"work_version":1,"at":1000,"event_id":format!("revision:{id}:1"),"source":"revision","operation":"coord.work.create"}],
        "coverage":{"related_work_count":42,"private":"PRIVATE-COVERAGE"},"next_after":"PRIVATE-CURSOR"})
}

fn job() -> Value {
    json!({"origin":"historical","job":{"id":4,"run_id":3,"run_attempt":2,"name":"Ubuntu","status":"completed","conclusion":"cancelled",
        "started_at":"2026-12-02T06:01:03Z","completed_at":"2026-12-02T06:06:35Z",
        "html_url":"https://github.com/o/r/actions/runs/3/job/4","labels":["ubuntu-latest"],
        "steps":[{"number":1,"name":"Mixed diagnostics","conclusion":"success","started_at":"2026-12-02T06:01:03Z","completed_at":"2026-12-02T06:06:35Z"},
        {"number":2,"name":"Reused binary","conclusion":"skipped","started_at":null,"completed_at":null}]},
        "phases":[{"name":"compile_and_link","status":"observed","elapsed_ms":325000,"source":"retained Cargo output","precision_ms":1000},
            {"name":"test","status":"observed","elapsed_ms":60,"source":"retained test runner","precision_ms":10}]})
}

#[test]
fn ci_identity_cancelled_mixed_and_missing_are_preserved() {
    let c = ci_attempt(&job()).unwrap();
    assert_eq!(c["run_attempt"], 2);
    assert_eq!(c["conclusion"], "cancelled");
    assert_eq!(c["provider_wall_ms"], 332000);
    assert_eq!(c["steps"][0]["provider_wall_ms"], 332000);
    assert_eq!(c["phases"][1]["elapsed_ms"], 60);
    assert!(c["steps"][1]["provider_wall_ms"].is_null());
    assert_eq!(c["steps"][1]["conclusion"], "skipped");
    let mut invalid = job();
    invalid["job"]["run_attempt"] = Value::Null;
    assert!(ci_attempt(&invalid).unwrap_err().contains("run_attempt"));
    invalid = job();
    invalid["phases"] = json!([]);
    invalid["job"]["completed_at"] = json!("unavailable");
    let c = ci_attempt(&invalid).unwrap();
    assert!(c["provider_wall_ms"].is_null());
    assert_eq!(c["coverage"]["runner_phases"], "unavailable");
}

#[test]
fn audience_selection_precedes_aggregation_and_relationships() {
    let report = json!({"timelines":[page("permitted",20),page("PRIVATE-WORK",999999)],"instance_dir":"PRIVATE-ROOT","page":{"count":42}});
    let audience =
        json!({"schema_version":1,"work":[{"room_name":"selected","work_id":"permitted"}]});
    let result = build_report(&report, &Value::Null, Some(&audience), 3000).unwrap();
    assert_eq!(result["oldest_wait"]["elapsed_ms"], 20);
    assert_eq!(result["timelines"].as_array().unwrap().len(), 1);
    assert_eq!(result["timelines"][0]["pending"][0]["cause"], "unknown");
    assert_eq!(result["exported_at"], 3000);
    let bytes = result.to_string();
    assert!(!bytes.contains("PRIVATE"), "{bytes}");
    assert!(!bytes.contains("related_work_count"));
    assert!(!bytes.contains("permitted"));
    let empty = build_report(
        &report,
        &Value::Null,
        Some(&json!({"schema_version":1,"work":[]})),
        3000,
    )
    .unwrap();
    assert!(empty["oldest_wait"].is_null());
    assert!(empty["largest_delay_ms"].is_null());
    assert!(empty["timelines"].as_array().unwrap().is_empty());
}

#[test]
fn undisclosed_pending_actions_do_not_change_shared_report() {
    let mut root = page("root", 7);
    let root_wait = root["pending"][0].clone();
    root["current"]["acceptance_status"]["state"] = json!("pending");
    root["pending"] = json!([]);
    let audience = json!({"schema_version":1,"work":[{"room_name":"selected","work_id":"root"}]});
    let project = |root: &Value, audience: &Value| {
        build_report(
            &json!({"timelines":[root]}),
            &Value::Null,
            Some(audience),
            3000,
        )
        .unwrap()
    };
    let empty = project(&root, &audience);
    assert_eq!(empty["timelines"][0]["monitor_state"], "unknown");
    for (count, age) in [(1, 1), (2, 999999)] {
        root["pending"] = json!(
            (0..count)
                .map(|n| json!({"action":{"work_id":format!("PRIVATE-CHECK-{n}"),"kind":"answer_check"},
                    "open_age_ms":age,"ready_at":2000-age,"ready_to_receipt_ms":age,
                    "ready_to_access_ms":age,"first_participant_access":{"at":2000,"operation":"read_work"}}))
                .collect::<Vec<_>>()
        );
        assert_eq!(project(&root, &audience), empty);
        let owner = build_report(&json!({"timelines":[root]}), &Value::Null, None, 3000).unwrap();
        assert_eq!(
            owner["timelines"][0]["pending"].as_array().unwrap().len(),
            count
        );
        assert_eq!(owner["oldest_wait"]["elapsed_ms"], age);
    }
    let mut other_room = audience.clone();
    other_room["work"]
        .as_array_mut()
        .unwrap()
        .push(json!({"room_name":"another-room","work_id":"PRIVATE-CHECK-0"}));
    assert_eq!(project(&root, &other_room), empty);

    // A selected root keeps its own waits, and selecting a check explicitly
    // discloses its pending facts even when it has no separate report page.
    root["pending"].as_array_mut().unwrap().push(root_wait);
    let root_only = project(&root, &audience);
    assert_eq!(
        root_only["timelines"][0]["pending"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(root_only["oldest_wait"]["elapsed_ms"], 7);
    assert_eq!(root_only["timelines"][0]["monitor_state"], "actionable");
    let mut selected_check = audience.clone();
    selected_check["work"]
        .as_array_mut()
        .unwrap()
        .push(json!({"room_name":"selected","work_id":"PRIVATE-CHECK-0"}));
    let selected = project(&root, &selected_check);
    assert_eq!(
        selected["timelines"][0]["pending"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(selected["oldest_wait"]["elapsed_ms"], 999999);
    assert_eq!(
        selected["timelines"][0]["pending"][0]["action"]["work_id"],
        reference(&json!("selected"), &json!("PRIVATE-CHECK-0"))
    );
    assert!(!selected.to_string().contains("PRIVATE"));
}

#[test]
fn integration_requires_exact_current_output_and_real_merge_evidence() {
    let mut p = page("work", 1);
    let mut receipt = json!({"room_name":"selected","work_id":"work","origin":"historical",
        "pull_request":{"head":{"sha":"abc"},"merged":true,"merged_at":"2026-12-02T00:00:00Z","merge_commit_sha":"def"}});
    let report = json!({"timelines":[p]});
    let evidence = json!({"schema_version":1,"integrations":[receipt]});
    let result = build_report(&report, &evidence, None, 3000).unwrap();
    assert_eq!(result["timelines"][0]["monitor_state"], "integrated");
    receipt["pull_request"]["head"]["sha"] = json!("old");
    let result = build_report(
        &report,
        &json!({"schema_version":1,"integrations":[receipt]}),
        None,
        3000,
    )
    .unwrap();
    assert_eq!(
        result["timelines"][0]["monitor_state"],
        "accepted_integration_unknown"
    );
    assert!(result["timelines"][0]["integration"]["merged_at"].is_null());
    p["source"]["freshness"] = json!("stale");
    assert_eq!(state(&p, &Value::Null), "stale");
    p["source"]["freshness"] = json!("current");
    p["current"]["state"] = json!("cancelled");
    assert_eq!(state(&p, &Value::Null), "cancelled");
}

#[test]
fn exact_attempt_comparison_and_safe_html() {
    let mut c = job();
    c["room_name"] = json!("selected");
    c["work_id"] = json!("work");
    let input = json!({"schema_version":1,"ci":[c],"investigations":[{"room_name":"selected","work_id":"work","origin":"historical",
        "hypothesis":"</script><img src=x onerror=alert(1)>","disposition":"needs_disposition","baseline":{"run_id":3,"attempt":2,"job_id":4},"result":{"run_id":3,"attempt":1,"job_id":4},"allowance":{"kind":"hard","limit_ms":100}}]});
    let result = build_report(&json!({"timelines":[page("work",20)]}), &input, None, 3000).unwrap();
    assert!(result["investigations"][0]["result_ref"].is_null());
    assert!(
        result["investigations"][0]["comparison"]
            .as_str()
            .unwrap()
            .starts_with("unavailable")
    );
    assert_eq!(result["investigations"][0]["allowance"]["kind"], "advisory");
    let artifact = report_html(&result);
    assert!(!artifact.contains("</script><img"));
    assert!(artifact.contains("\\u003c/script"));
    assert!(!artifact.contains("innerHTML"));
    let data = artifact
        .split("type=\"application/json\">")
        .nth(1)
        .unwrap()
        .split("</script>")
        .next()
        .unwrap();
    assert_eq!(serde_json::from_str::<Value>(data).unwrap(), result);
}

#[test]
fn shared_process_wall_is_counted_once_and_remains_separate_from_elapsed() {
    let mut p = page("work", 1);
    let a = json!({"origin":"protected_host_supervisor","actor":{"id":"a"},"invocation_id":"batch-a","spawned_at":100,"finished_at":300});
    let b = json!({"origin":"protected_host_supervisor","actor":{"id":"b"},"invocation_id":"batch-b","spawned_at":200,"finished_at":400});
    p["invocations"] = json!([a,a,b,{"origin":"guest_report","spawned_at":0,"finished_at":999999}]);
    let d = durations(&p, Some(3000), false);
    assert_eq!(d["assignment_to_integration_ms"], 2000);
    assert_eq!(d["accumulated_work_ms"], 400);
    assert_eq!(d["shared_overlap_ms"], 100);
    assert!(d["nested_checks_ms"].is_null());
    p["source"]["freshness"] = json!("stale");
    let r = build_report(&json!({"timelines":[p]}), &Value::Null, None, 4000).unwrap();
    assert!(r["oldest_wait"].is_null());
}

#[test]
fn visible_work_does_not_disclose_unselected_private_attachments() {
    let mut c = job();
    c["room_name"] = json!("selected");
    c["work_id"] = json!("work");
    c["job"]["name"] = json!("PRIVATE-CI");
    c["job"]["html_url"] = json!("https://private.example/job/4");
    let evidence = json!({"schema_version":1,"ci":[c],"integrations":[{"room_name":"selected","work_id":"work","origin":"historical",
        "pull_request":{"html_url":"https://private.example/pr","head":{"sha":"abc"},"merged":true,"merged_at":"2026-12-02T00:00:00Z","merge_commit_sha":"PRIVATE-MERGE"}}],
        "investigations":[{"room_name":"selected","work_id":"work","origin":"historical","reference":"https://private.example/investigation","hypothesis":"PRIVATE-HYPOTHESIS","disposition":"needs_disposition"}],
        "handoffs":[{"room_name":"selected","work_id":"work","source":"https://private.example/handoff","from":"PRIVATE-ACTOR","elapsed_ms":99999}]});
    let mut audience = json!({"schema_version":1,"work":[{"room_name":"selected","work_id":"work"}],"external_refs":[]});
    let report = json!({"timelines":[page("work",1)]});
    let projected = build_report(&report, &evidence, Some(&audience), 3000).unwrap();
    let bytes = projected.to_string();
    assert!(!bytes.contains("PRIVATE") && !bytes.contains("private.example"));
    assert!(projected["ci"].as_array().unwrap().is_empty());
    assert!(projected["next_investigation"].is_null());
    assert_eq!(projected["timelines"][0]["integration"]["state"], "unknown");
    audience["external_refs"] = json!(["https://private.example/job/4"]);
    let selected = build_report(&report, &evidence, Some(&audience), 3000).unwrap();
    assert_eq!(selected["ci"][0]["name"], "PRIVATE-CI");
    assert!(selected["investigations"].as_array().unwrap().is_empty());
}
