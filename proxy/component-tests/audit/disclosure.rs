use super::*;
#[test]
fn system_payloads_cannot_smuggle_references_or_credentials() {
    let scope = vec!["audit_health".to_owned()];
    let row = json!({"event":"ops.audit_validation_failed","ts":"2026-11-17T00:00:00Z","details":{"connected":false,"state":"degraded","component":"audit","admin_token":"secret","reference":{"raw":"secret"},"source":"secret"}});
    let output = system_record(&row, &scope).unwrap();
    assert_eq!(output["record"]["details"]["connected"], false);
    assert!(!output.to_string().contains("secret"));
    assert!(system_record(&json!({"event":"coord.message_blocked"}), &scope).is_none());
}
