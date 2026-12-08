//! The adopted Gateway contract fixes repository and check identity before I/O.
use safeyolo_proxy::{
    contracts::{ContractBinding, ContractRequest, enforce_request},
    services::ServiceDefinition,
};
use serde_json::json;

#[test]
fn check_publishing_refuses_another_name_repository_and_success_like_nonverdicts() {
    let service =
        ServiceDefinition::from_yaml(include_str!("../../cli/src/safeyolo/services/github.yaml"))
            .unwrap();
    let contract = service.capabilities["publish_checks"]
        .contract
        .as_ref()
        .unwrap();
    let binding:ContractBinding=serde_json::from_value(json!({"agent":"gate:extra","service":"github","capability":"publish_checks","template":"github.publish_checks.v1",
        "bound_values":{"owner":"owner","repository":"repo","check_name":"Extra check"},"grantable_operations":["create_check"]})).unwrap();
    let headers = vec![
        ("Content-Type".into(), "application/json".into()),
        ("User-Agent".into(), "SafeYolo-check-publisher".into()),
    ];
    let original = json!({"name":"Extra check","head_sha":"1".repeat(40),"external_id":"publication-owned","status":"completed","conclusion":"success","output":{"title":"Extra check","summary":"adopted verifier"}});
    for (repository, name, conclusion, allowed) in [
        ("repo", "Extra check", "success", true),
        ("repo", "Extra check", "failure", true),
        ("other", "Extra check", "success", false),
        ("repo", "Other check", "success", false),
        ("repo", "Extra check", "neutral", false),
        ("repo", "Extra check", "skipped", false),
    ] {
        let mut body = original.clone();
        body["name"] = json!(name);
        body["conclusion"] = json!(conclusion);
        let bytes = serde_json::to_vec(&body).unwrap();
        let path = format!("/repos/owner/{repository}/check-runs");
        let result = enforce_request(
            contract,
            Some(&binding),
            "Authorization",
            ContractRequest {
                method: "POST",
                target: &path,
                headers: &headers,
                body: &bytes,
            },
        );
        assert_eq!(
            result.is_ok(),
            allowed,
            "{repository} {name} {conclusion}: {result:?}"
        );
    }
}
