use safeyolo_operator_cli::operator_output;
use serde_json::{Value, json};
use std::process::Command;

#[test]
fn coord_output_child() {
    let Ok(payload) = std::env::var("SAFEYOLO_TEST_COORD_OUTPUT") else {
        return;
    };
    safeyolo_operator_output::install();
    operator_output::set_json_requested(std::env::var_os("SAFEYOLO_TEST_COORD_JSON").is_some());
    operator_output::coord(&serde_json::from_str(&payload).unwrap()).unwrap();
}

fn assert_output(payload: Value, expected: &[&str]) -> String {
    let mut rendered = String::new();
    for json_mode in [false, true] {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "coord_output_child", "--nocapture"])
            .env("SAFEYOLO_TEST_COORD_OUTPUT", payload.to_string())
            .env_remove("SAFEYOLO_TEST_COORD_JSON");
        if json_mode {
            command.env("SAFEYOLO_TEST_COORD_JSON", "1");
        }
        let output = command.output().unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(output.status.success(), "{text}");
        if json_mode {
            let from = text.find('{').unwrap();
            let to = text.rfind('}').unwrap() + 1;
            assert_eq!(
                serde_json::from_str::<Value>(&text[from..to]).unwrap(),
                payload
            );
        } else {
            for value in expected {
                assert!(text.contains(value), "Missing {value:?} in {text}");
            }
            rendered = text;
        }
    }
    rendered
}

#[test]
fn coord_text_shows_nested_signal_list_records() {
    assert_output(
        json!({"items": [{"signal": {
            "signal_id": "signal-review",
            "kind": "operator_input",
            "state": "open",
            "summary": "Review the retained recovery result"
        }}], "next_after": null}),
        &[
            "signal-review",
            "operator_input",
            "open",
            "Review the retained recovery result",
        ],
    );
}

#[test]
fn coord_text_shows_prerequisite_recovery_from_both_response_shapes() {
    let prerequisite = json!({
        "id": "prerequisite-release",
        "version": 4,
        "operation_id": "operation-publish",
        "attempts": 2,
        "record": {
            "state": "uncertain",
            "detail": "Provider reply was lost",
            "resolution": {"summary": "Checked the published result"}
        }
    });
    let expected = [
        "Prerequisite: prerequisite-release",
        "Version: 4",
        "Operation: operation-publish",
        "Attempts: 2",
        "State: uncertain",
        "Detail: Provider reply was lost",
        "Recovery observation: Checked the published result",
    ];
    assert_output(json!({"prerequisite": &prerequisite}), &expected);
    assert_output(prerequisite, &expected);
}

#[test]
fn coord_text_exposes_work_output_and_review_decisions() {
    let outputs = assert_output(
        json!({"work_id":"work-root","next_after_version":12,"items":[{
            "work_version":12,"target_generation":4,"target_ref":"artifact:v4",
            "output":{"execution_outcome":"uncertain","summary":"Provider reply lost"}
        }]}),
        &[
            "artifact:v4",
            "uncertain",
            "Provider reply lost",
            "Next page (--after-version): 12",
        ],
    );
    assert!(!outputs.contains("Next page (--after):"), "{outputs}");
    assert_output(
        json!({"work_id":"work-root","target_generation":4,"next_after":"att-1","items":[{
            "attestation":{"attestation_id":"att-1","kind":"review","verdict":"reject",
                "target_generation":3,"summary":"Evidence missing"},"current":false
        }]}),
        &[
            "Current output generation: 4",
            "att-1",
            "reject",
            "no",
            "Evidence missing",
            "Next page (--after): att-1",
        ],
    );
    assert_output(
        json!({"work_id":"work-root","next_after":null,"items":[{
            "work_id":"work-review","title":"Review release","version":2,
            "review_status":{"kind":"challenge","state":"unresolved","subject_current":false}
        }]}),
        &["work-review", "challenge", "unresolved", "no"],
    );
    assert_output(
        json!({"work":{"work_id":"work-root","state":"claimed","assignee":{"id":"ag-assigned"},
            "claim_agent_id":"ag-holder","claim_expires_at":0,"target_generation":4}}),
        &[
            "Assignee: ag-assigned",
            "Claim holder: ag-holder",
            "Claim expires: 1970-01-01T00:00:00Z",
            "Output generation: 4",
        ],
    );
}

#[test]
fn coord_text_preserves_empty_pages_and_current_applicability() {
    for payload in [
        json!({"room_id":"room","work_id":"work-root","items":[],"next_after_version":null}),
        json!({"room_id":"room","work_id":"work-root","items":[],"next_after":null}),
    ] {
        let output = assert_output(payload, &["No records in this selection."]);
        assert!(!output.contains("Next page"), "{output}");
    }
    assert_output(
        json!({"room_id":"room","work_id":"work-root","target_generation":0,"items":[],"next_after":null}),
        &[
            "Current output generation: 0",
            "No records in this selection.",
        ],
    );
    assert_output(
        json!({"room_id":"room","work_id":"work-root","target_generation":4,"items":[
            {"attestation":{"attestation_id":"att-1","kind":"acceptance","verdict":"reject",
                "target_generation":3,"summary":"Old rejection"},"current":false},
            {"attestation":{"attestation_id":"att-2","kind":"acceptance","verdict":"approve",
                "target_generation":4,"summary":"Current approval"},"current":true}
        ],"next_after":null}),
        &[
            "CURRENT OUTPUT",
            "att-1",
            "reject",
            "no",
            "att-2",
            "approve",
            "yes",
        ],
    );
    assert_output(
        json!({"room_id":"room","work_id":"work-root","items":[
            {"work_id":"work-check","title":"Check","version":2,
                "review_status":{"kind":"check","state":"answered","subject_current":true}},
            {"work_id":"work-challenge","version":3,"state":"done","details_truncated":true,
                "review_status":{"kind":"challenge","state":"resolved","subject_current":false}}
        ],"next_after":"work-challenge"}),
        &[
            "work-check",
            "answered",
            "yes",
            "work-challenge",
            "resolved",
            "no",
            "Next page (--after): work-challenge",
        ],
    );
}

#[test]
fn coord_text_distinguishes_unassigned_and_durable_claims() {
    assert_output(
        json!({"work_id":"work-root","state":"open","assignee":null,
            "claim_agent_id":null,"claim_expires_at":null,"target_generation":0,"output":null}),
        &[
            "State: open",
            "Assignee: unassigned",
            "Claim holder: none",
            "Output generation: 0",
            "Output: none",
        ],
    );
    assert_output(
        json!({"work":{"work_id":"work-root","state":"done","assignee":{"kind":"agent","id":"ag-assigned"},
            "claim_agent_id":"ag-holder","claim_expires_at":null,"target_generation":4,
            "output":{"execution_outcome":"failed","summary":"Compiler failed"}}}),
        &[
            "State: done",
            "Assignee: ag-assigned",
            "Claim holder: ag-holder",
            "Claim expires: never",
            "Output generation: 4",
            "Output execution: failed",
            "Output summary: Compiler failed",
        ],
    );
}

#[test]
fn coord_text_distinguishes_federation_reachability_and_permission() {
    assert_output(
        json!({"home":"peer","broker_authentication":"authenticated",
            "owner":{"reachable":true,"identity_verified":true,"permitted":false,"status":403},
            "notifications":{"stream":"not_created","retained_delivery":"not_checked","reason":"No subscription yet"}}),
        &[
            "Broker authentication: authenticated",
            "Owner reachable: yes",
            "Owner permitted probe: no",
            "Owner response status: 403",
            "Notification stream: not_created",
            "Notification detail: No subscription yet",
        ],
    );
    assert_output(
        json!({"configuration_active":true,"broker_authentication":"authenticated",
            "owner":"reachable","notifications":{"jetstream":"available","retained_delivery":"not_checked"}}),
        &[
            "Saved configuration active: yes",
            "Owner: reachable",
            "Notification JetStream: available",
        ],
    );
}

#[test]
fn coord_text_distinguishes_local_saved_configuration_from_active_endpoint() {
    assert_output(
        json!({"instance_id":"local","configured":{"valid":true,"broker":{
                "listen":"127.0.0.2","mode":"tls","local_server_name":"broker.test","peers":[]}},
            "active_endpoint":{"mode":"loopback","url":"nats://127.0.0.1:4222"},
            "configuration_active":false,"broker_authentication":"authenticated",
            "owner":"reachable","operation_permission":"not_checked",
            "notifications":{"jetstream":"available","retained_delivery":"not_checked"}}),
        &[
            "Instance: local",
            "Configured broker listen address: 127.0.0.2",
            "Configured broker server name: broker.test",
            "Configured broker protection: tls",
            "Active endpoint: nats://127.0.0.1:4222",
            "Saved configuration active: no",
            "Operation permission: not_checked",
        ],
    );
    assert_output(
        json!({"instance_id":"local","configured":{"valid":true,"broker":null},"active":null,
            "configuration_active":false,"broker_authentication":"not_checked","owner":"unavailable",
            "notifications":"not_checked","recovery":"Start this instance's Coord, then its proxy."}),
        &[
            "Configured broker: default",
            "Active endpoint: unavailable",
            "Owner: unavailable",
            "Notifications: not_checked",
            "Next action: Start this instance's Coord, then its proxy.",
        ],
    );
    assert_output(
        json!({"instance_id":"local","configured":{"valid":false,"reason":"Invalid broker configuration",
                "recovery":"Correct coord-federation.json and validate it with federation broker check before restarting this instance."},
            "active_endpoint":{"mode":"loopback","url":"nats://127.0.0.1:4222"},
            "configuration_active":false,"broker_authentication":"authenticated","owner":"reachable",
            "notifications":{"jetstream":"unavailable","retained_delivery":"not_checked"}}),
        &[
            "Saved configuration valid: no",
            "Active endpoint: nats://127.0.0.1:4222",
            "Configuration detail: Invalid broker configuration",
            "Configuration recovery: Correct coord-federation.json",
            "Notification JetStream: unavailable",
            "Retained notification delivery: not_checked",
        ],
    );
}

#[test]
fn coord_text_preserves_remote_federation_failures_and_recovery() {
    let mut payload = json!({"home":"peer","instance_id":"local","expected_owner":"remote",
        "configured":{"mode":"tls","url":"tls://broker.test:4222"},
        "protection":{"verified":false,"reason":"Certificate unavailable"},
        "broker_authentication":"not_checked","owner":"not_checked","notifications":"not_checked",
        "operation_permission":"not_checked","recovery":"Restore the selected protected endpoint on its owning host; no alternate mode was selected."});
    assert_output(
        payload.clone(),
        &[
            "Home: peer",
            "Expected owner: remote",
            "Configured endpoint: tls://broker.test:4222",
            "Active endpoint: unavailable",
            "Transport verified: no",
            "Broker authentication: not_checked",
            "Owner: not_checked",
            "Transport detail: Certificate unavailable",
            "Next action: Restore the selected protected endpoint",
        ],
    );
    payload["protection"] = json!({"verified":true});
    payload["broker_authentication"] = json!("denied");
    payload["connection_failure"] = json!("Authentication");
    assert_output(
        payload.clone(),
        &[
            "Broker authentication: denied",
            "Connection failure: Authentication",
            "Owner: not_checked",
            "Notifications: not_checked",
        ],
    );
    payload["broker_authentication"] = json!("authenticated");
    payload["active_endpoint"] = payload["configured"].clone();
    payload
        .as_object_mut()
        .unwrap()
        .remove("connection_failure");
    payload.as_object_mut().unwrap().remove("recovery");
    payload["owner"] = json!({"reachable":false,
        "recovery":"Check the selected owner's running proxy and federation responder; broker authentication alone does not establish owner reachability."});
    payload["notifications"] = json!({"stream":"unavailable","retained_delivery":"not_checked",
        "recovery":"On the owner, restore the scoped retained notification stream without repeating uncertain operations."});
    assert_output(
        payload.clone(),
        &[
            "Active endpoint: tls://broker.test:4222",
            "Broker authentication: authenticated",
            "Owner reachable: no",
            "Owner recovery: Check the selected owner's running proxy",
            "Notification stream: unavailable",
            "Notification recovery: On the owner, restore the scoped retained notification stream",
        ],
    );
    payload["owner"] =
        json!({"reachable":"unknown","reason":"unexpected owner reply; no operation attempted"});
    assert_output(
        payload.clone(),
        &[
            "Owner reachable: unknown",
            "Owner detail: unexpected owner reply; no operation attempted",
        ],
    );
    payload["owner"] =
        json!({"reachable":true,"identity_verified":true,"result":{"instance_id":"remote"}});
    assert_output(
        payload,
        &[
            "Owner reachable: yes",
            "Owner identity verified: yes",
            "Operation permission: not_checked",
        ],
    );
}
