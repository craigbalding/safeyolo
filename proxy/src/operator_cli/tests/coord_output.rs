#![cfg(feature = "operator-output")]

use safeyolo_operator_cli::operator_output;
use serde_json::{Value, json};
use std::process::Command;

#[test]
fn coord_output_child() {
    let Ok(payload) = std::env::var("SAFEYOLO_TEST_COORD_OUTPUT") else {
        return;
    };
    operator_output::set_json_requested(std::env::var_os("SAFEYOLO_TEST_COORD_JSON").is_some());
    operator_output::coord(&serde_json::from_str(&payload).unwrap()).unwrap();
}

fn assert_output(payload: Value, expected: &[&str]) {
    for json_mode in [false, true] {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "coord_output_child", "--nocapture"])
            .env("SAFEYOLO_TEST_COORD_OUTPUT", payload.to_string());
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
            assert!(!text.contains("unavailable"), "{text}");
        }
    }
}

#[test]
fn coord_text_exposes_work_output_and_review_decisions() {
    assert_output(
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
