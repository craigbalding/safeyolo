use super::*;

fn healthy() -> Value {
    let mut steps: Vec<_> = REQUEST_CONTROLS
        .iter()
        .map(|control| {
            json!({
                "control":control_label(control), "hook":"request", "state":"evaluated",
                "outcome":"allowed", "duration_us":1
            })
        })
        .collect();
    steps.push(json!({"control":"probe-sink", "hook":"request", "state":"evaluated", "outcome":"probe_terminated"}));
    json!({"agent_id":"alice", "request_id":"owned", "truncated":false,
        "incomplete":false, "steps":steps, "not_loaded":[]})
}

fn verdict(trace: &Value) -> Value {
    classify(trace, "alice", "owned")["verdict"].clone()
}

#[test]
fn doctor_uses_first_request_observations_and_all_error_observations() {
    let mut trace = healthy();
    assert_eq!(verdict(&trace), "pass");
    let duplicate = trace["steps"][0].clone();
    trace["steps"].as_array_mut().unwrap().push(duplicate);
    trace["steps"].as_array_mut().unwrap().push(
        json!({"control":"extra", "hook":"request", "state":"evaluated", "outcome":"observed"}),
    );
    assert_eq!(verdict(&trace), "pass");
    trace["steps"].as_array_mut().unwrap().push(
        json!({"control":"extra", "hook":"response", "state":"error", "reason":"OwnedFailure"}),
    );
    assert_eq!(verdict(&trace), "fail");
    trace = healthy();
    trace["steps"].as_array_mut().unwrap().swap(0, 1);
    assert_eq!(verdict(&trace), "fail");
}

#[test]
fn doctor_distinguishes_disabled_preempted_absent_failed_and_incomplete() {
    for reason in ["control_disabled", "policy_disabled"] {
        let mut trace = healthy();
        trace["steps"][2] =
            json!({"control":"credentials", "hook":"request", "state":"bypassed", "reason":reason});
        assert_eq!(verdict(&trace), "pass", "{reason}");
    }
    let mut trace = healthy();
    trace["steps"][2] = json!({"control":"credentials", "hook":"request", "state":"bypassed", "reason":"prior_response", "details":{"preempted_by":"network"}});
    let result = classify(&trace, "alice", "owned");
    assert_eq!(result["verdict"], "warn");
    assert!(result.to_string().contains("earlier response"));
    for state in ["not_loaded", "error", "unknown"] {
        let mut trace = healthy();
        trace["steps"][2]["state"] = json!(state);
        assert_eq!(verdict(&trace), "fail", "{state}");
    }
    for flag in ["truncated", "incomplete"] {
        let mut trace = healthy();
        trace[flag] = json!(true);
        assert_eq!(verdict(&trace), "fail", "{flag}");
    }
    for field in ["steps", "agent_id", "request_id", "truncated", "incomplete"] {
        let mut trace = healthy();
        trace.as_object_mut().unwrap().remove(field);
        assert_eq!(verdict(&trace), "fail", "{field}");
    }
    let mut trace = healthy();
    trace["steps"].as_array_mut().unwrap().remove(2);
    let result = classify(&trace, "alice", "owned");
    assert_eq!(result["verdict"], "fail");
    assert!(result.to_string().contains("no request execution evidence"));
    trace["not_loaded"] = json!([{"control":"credentials", "state":"not_loaded"}]);
    assert!(
        classify(&trace, "alice", "owned")
            .to_string()
            .contains("credentials: not loaded")
    );
}

#[test]
fn trace_nodes_are_scoped_to_observed_steps_and_never_choose_the_verdict() {
    let mut trace = healthy();
    trace["triage"] = json!([{"node":"cls.trace_error","step":0}]);
    assert_eq!(verdict(&trace), "pass");
    assert!(classify(&trace, "bob", "owned")["triage"].is_null());
    trace["steps"] = json!([
        {"control":"credentials","hook":"request","state":"evaluated","outcome":"detected"},
        {"control":"credentials","hook":"response","state":"evaluated","outcome":"detected"},
        {"control":"credentials","hook":"request","state":"evaluated","outcome":"unknown"},
        {"control":"credentials","hook":"request","state":"error","reason":"failure"}
    ]);
    assert_eq!(
        triage::nodes(&trace),
        json!([
            {"node":"cls.credguard_trace_detected","step":0},
            {"node":"cls.trace_error","step":3},
            {"node":"cls.credguard_trace_error","step":3}
        ])
    );
    trace["incomplete"] = json!(true);
    assert_eq!(
        triage::nodes(&trace),
        json!([{"node":"cls.trace_truncated"}])
    );
}

#[test]
fn active_sandboxes_and_idle_instances_have_distinct_requirements() {
    for state in ["running", "starting", "degraded", "stopped", "unknown"] {
        let agents = json!({"agents":[{"runtime_state":"stopped"},{"runtime_state":state}]});
        assert_eq!(
            has_active_sandbox(&agents),
            matches!(state, "running" | "starting" | "degraded")
        );
    }
    assert!(!has_active_sandbox(&json!({"agents":[]})));
}

#[test]
fn coordination_requires_consistent_client_and_jetstream_evidence() {
    let client = |state, response| json!({"local_connection":state, "broker_response":response});
    let connected = client("Connected", "responded");
    assert_eq!(coord_verdict(&connected, "matching", Some(true)).0, "pass");
    let stale = coord_verdict(&connected, "matching", Some(false));
    assert_eq!(stale.0, "warn");
    assert!(stale.1.contains("endpoint differs"));
    for response in ["timeout", "unavailable"] {
        let report = client("Connected", response);
        assert_eq!(coord_verdict(&report, "matching", Some(true)).0, "fail");
    }
    let disconnected = client("Disconnected", "unverified");
    let down = coord_verdict(&disconnected, "absent", None);
    let offline = coord_verdict(&disconnected, "matching", Some(true));
    assert_eq!((down.0, offline.0), ("warn", "warn"));
    assert_ne!(down.1, offline.1);
    for incomplete in [client("Disconnected", "responded"), json!({})] {
        assert_eq!(coord_verdict(&incomplete, "unknown", None).0, "unknown");
    }
}

#[test]
fn restart_requires_observed_listener_failure_and_an_owned_proxy() {
    for responsive in [Value::Null, json!(true), json!(false)] {
        let mut report = json!({"checks":[
            {"id":"config","status":"pass"}, {"id":"policy","status":"pass"},
            {"id":"certificate","status":"pass"}, {"id":"trust","status":"pass"},
            {"id":"tokens","status":"pass"}, {"id":"logs","status":"pass"}, {"id":"admin","status":"fail"},
            {"id":"pipeline","name":"renamed","details":{"responsive":responsive}}
        ]});
        let action = recovery::diagnose(
            &mut report,
            Ok(Some(json!({"pid":42}))),
            Some(recovery::AdminFailure::Timeout),
            "safeyolo",
        );
        assert_eq!(
            matches!(action, Some(recovery::Action::Restart(_))),
            responsive == false
        );
        assert!(
            recovery::diagnose(
                &mut report,
                Ok(None),
                Some(recovery::AdminFailure::Timeout),
                "safeyolo"
            )
            .is_none()
        );
    }
}

#[test]
fn capture_excludes_unexpected_admin_values() {
    let report = json!({"checks":[
        {"id":"coord","details":{"local_connection":"private","broker_response":"private"}},
        {"id":"active_policy","details":{"saved_matches_active":"private"}}
    ]});
    assert!(!evidence::evidence(&report).to_string().contains("private"));
}

#[test]
fn replay_service_observations_and_withdraw_incomplete_offers() {
    use recovery::AdminFailure::*;
    // Independent observations from the systrap service cases. A timeout is
    // actionable only with ownership and all listeners timing out.
    for (case, owned, failure, responsive, expected) in [
        ("admin_stall", true, Some(Timeout), Some(true), None),
        (
            "missing_readiness",
            true,
            Some(MissingReadiness),
            Some(true),
            None,
        ),
        ("wrong_admin", true, Some(Authentication), Some(true), None),
        (
            "wrong_instance",
            true,
            Some(IdentityMismatch),
            Some(false),
            None,
        ),
        (
            "stale_marker",
            true,
            Some(StaleReadiness),
            Some(false),
            None,
        ),
        ("invalid_marker", false, Some(InvalidReadiness), None, None),
        (
            "unknown_runtime",
            true,
            Some(IdentityUnverified),
            Some(false),
            None,
        ),
        ("admin_error", true, None, Some(false), None),
        ("freeze", true, Some(Timeout), Some(false), Some("restart")),
        (
            "proxy_crash",
            false,
            Some(ConnectionRefused),
            None,
            Some("start"),
        ),
        (
            "offline",
            false,
            Some(MissingReadiness),
            None,
            Some("start"),
        ),
    ] {
        let mut report = json!({"checks":[]});
        for check in [
            Check::Config,
            Check::Policy,
            Check::Certificate,
            Check::Trust,
            Check::Tokens,
            Check::Logs,
        ] {
            report["checks"]
                .as_array_mut()
                .unwrap()
                .push(json!({"id":check.id(),"status":"pass"}));
        }
        report["checks"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":"pipeline","details":{"responsive":responsive}}));
        let proxy = || Ok(owned.then(|| json!({"pid":42})));
        recovery::diagnose(&mut report, proxy(), failure, "safeyolo");
        assert_eq!(
            report["troubleshooting"]["action"].as_str(),
            expected,
            "{case}"
        );
        for index in 0..6 {
            let mut partial = report.clone();
            partial["checks"][index]["status"] = json!("unknown");
            assert!(
                recovery::diagnose(&mut partial, proxy(), failure, "safeyolo").is_none(),
                "{case}"
            );
        }
        assert!(
            recovery::diagnose(&mut report, Err("uncertain".into()), failure, "safeyolo").is_none()
        );
    }
}
