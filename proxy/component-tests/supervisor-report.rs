use super::*;
use serde_json::json;

fn invocation() -> Value {
    json!({"id":format!("invocation-{}", "a".repeat(32)),"harness":"codex","prepared_at":0})
}

#[test]
fn omitted_optional_fields_round_trip_without_changing_the_wire() {
    let report: Report = serde_json::from_value(json!({
        "kind":"invocation","invocation":invocation(),"actions":[{"key":"action"}]
    }))
    .unwrap();
    report.validate().unwrap();
    let wire = serde_json::to_value(report).unwrap();
    assert_eq!(wire["kind"], "invocation");
    assert!(wire["invocation"]["spawned_at"].is_null());
    assert!(wire["invocation"]["exit_code"].is_null());
    assert_eq!(wire["actions"], json!([{"key":"action"}]));
}

#[test]
fn unknown_fields_and_wrong_wire_types_are_refused() {
    for extra in [
        json!({"trusted_scheduler":true}),
        json!({"prepared_at":"0"}),
    ] {
        let mut value = invocation();
        value
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        assert!(serde_json::from_value::<Invocation>(value).is_err());
    }
    assert!(
        serde_json::from_value::<Report>(json!({
            "kind":"capacity","action":{},"observed_at":0,"cursor":1,"trusted_scheduler":true
        }))
        .is_err()
    );
}

#[test]
fn invocation_validation_keeps_the_existing_errors_and_boundaries() {
    for (field, value) in [
        ("id", json!("invocation-ABC")),
        ("harness", json!("unknown")),
        ("prepared_at", json!(-1)),
        ("spawned_at", json!(-1)),
        ("startup_at", json!(1)),
        ("finished_at", json!(1)),
        ("finish", json!("exit")),
    ] {
        let mut wire = invocation();
        wire[field] = value;
        let record: Invocation = serde_json::from_value(wire).unwrap();
        assert_eq!(record.validate(), Err("invalid supervisor invocation"));
    }
    let mut wire = invocation();
    wire["finished_at"] = json!(1);
    wire["finish"] = json!("interrupted");
    serde_json::from_value::<Invocation>(wire)
        .unwrap()
        .validate()
        .unwrap();
}

#[test]
fn capacity_and_invocation_reports_keep_the_action_bound() {
    for count in [0, 1, 16, 17] {
        let record: Report = serde_json::from_value(json!({
            "kind":"invocation","invocation":invocation(),"actions":vec![json!({});count]
        }))
        .unwrap();
        assert_eq!(record.validate().is_ok(), (1..=16).contains(&count));
    }
    let record: Report = serde_json::from_value(json!({
        "kind":"capacity","action":{"key":"action"},"observed_at":-1,"cursor":0
    }))
    .unwrap();
    assert_eq!(record.actions(), &[json!({"key":"action"})]);
    assert_eq!(record.validate(), Err("invalid supervisor observation"));
}
