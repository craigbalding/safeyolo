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

#[test]
fn issue_management_enforces_repository_operations_and_fields() {
    let service =
        ServiceDefinition::from_yaml(include_str!("../../cli/src/safeyolo/services/github.yaml"))
            .unwrap();
    let contract = service.capabilities["manage_issues"]
        .contract
        .as_ref()
        .unwrap();
    let binding: ContractBinding = serde_json::from_value(json!({
        "agent": "issue-manager", "service": "github", "capability": "manage_issues",
        "template": "github.manage_issues.v1",
        "bound_values": {"owner": "owner", "repository": "repo"},
        "grantable_operations": ["list_issues", "read_issue", "list_issue_comments",
                                 "create_issue", "update_issue", "comment_issue"]
    }))
    .unwrap();
    let headers = vec![("Content-Type".into(), "application/json".into())];
    for (method, path, body, allowed) in [
        ("GET", "/repos/owner/repo/issues", None, true),
        (
            "GET",
            "/repos/owner/repo/issues?state=all&labels=bug,triage&sort=updated&direction=asc&per_page=100&page=2",
            None,
            true,
        ),
        ("GET", "/repos/owner/repo/issues/9", None, true),
        (
            "GET",
            "/repos/owner/repo/issues/9/comments?per_page=1&page=2",
            None,
            true,
        ),
        (
            "POST",
            "/repos/owner/repo/issues",
            Some(json!({"title": "Follow-up"})),
            true,
        ),
        (
            "POST",
            "/repos/owner/repo/issues",
            Some(
                json!({"title": "Follow-up", "body": "Details", "labels": ["bug"], "assignees": ["owner"], "milestone": 1}),
            ),
            true,
        ),
        (
            "POST",
            "/repos/owner/repo/issues",
            Some(json!({"title": "Follow-up", "milestone": null})),
            true,
        ),
        (
            "PATCH",
            "/repos/owner/repo/issues/9",
            Some(
                json!({"title": "Revised", "body": "Evidence", "state": "closed", "state_reason": "completed", "labels": [], "assignees": [], "milestone": null}),
            ),
            true,
        ),
        (
            "PATCH",
            "/repos/owner/repo/issues/9",
            Some(json!({"state": "closed", "state_reason": "not_planned", "milestone": 2})),
            true,
        ),
        (
            "PATCH",
            "/repos/owner/repo/issues/9",
            Some(json!({"state": "open", "state_reason": "reopened"})),
            true,
        ),
        (
            "PATCH",
            "/repos/owner/repo/issues/9",
            Some(json!({"state_reason": null})),
            true,
        ),
        (
            "POST",
            "/repos/owner/repo/issues/9/comments",
            Some(json!({"body": "Disposition"})),
            true,
        ),
        ("GET", "/repos/other/repo/issues/9", None, false),
        (
            "POST",
            "/repos/owner/other/issues",
            Some(json!({"title": "Wrong repository"})),
            false,
        ),
        ("GET", "/repos/owner/repo/issues?unknown=true", None, false),
        ("GET", "/repos/owner/repo/issues/9?state=open", None, false),
        (
            "GET",
            "/repos/owner/repo/issues/9/comments?since=2026-01-01",
            None,
            false,
        ),
        ("GET", "/repos/owner/repo/issues?per_page=0", None, false),
        (
            "GET",
            "/repos/owner/repo/issues/9/comments?per_page=101",
            None,
            false,
        ),
        ("GET", "/repos/owner/repo/issues?page=two", None, false),
        ("GET", "/repos/owner/repo/issues/9", Some(json!({})), false),
        (
            "POST",
            "/repos/owner/repo/issues?state=open",
            Some(json!({"title": "Extra query"})),
            false,
        ),
        ("POST", "/repos/owner/repo/issues", Some(json!({})), false),
        (
            "POST",
            "/repos/owner/repo/issues",
            Some(json!({"title": 1})),
            false,
        ),
        (
            "POST",
            "/repos/owner/repo/issues",
            Some(json!({"title": "Extra field", "draft": true})),
            false,
        ),
        (
            "POST",
            "/repos/owner/repo/issues",
            Some(json!({"title": "Wrong type", "labels": [1]})),
            false,
        ),
        (
            "POST",
            "/repos/owner/repo/issues",
            Some(json!({"title": "Wrong type", "assignees": "owner"})),
            false,
        ),
        (
            "POST",
            "/repos/owner/repo/issues",
            Some(json!({"title": "Wrong type", "milestone": "1"})),
            false,
        ),
        (
            "PATCH",
            "/repos/owner/repo/issues/9",
            Some(json!({"state": "merged"})),
            false,
        ),
        (
            "PATCH",
            "/repos/owner/repo/issues/9",
            Some(json!({"state_reason": "duplicate"})),
            false,
        ),
        (
            "PATCH",
            "/repos/owner/repo/issues/9",
            Some(json!({"maintainer_can_modify": true})),
            false,
        ),
        (
            "PATCH",
            "/repos/owner/repo/issues/9",
            Some(json!({"body": false})),
            false,
        ),
        (
            "POST",
            "/repos/owner/repo/issues/9/comments",
            Some(json!({})),
            false,
        ),
        (
            "POST",
            "/repos/owner/repo/issues/9/comments",
            Some(json!({"body": "Extra field", "path": "file"})),
            false,
        ),
        ("DELETE", "/repos/owner/repo/issues/9", None, false),
        (
            "PUT",
            "/repos/owner/repo/issues/9",
            Some(json!({"state": "closed"})),
            false,
        ),
        (
            "PUT",
            "/repos/owner/repo/pulls/9/merge",
            Some(json!({"sha": "a".repeat(40)})),
            false,
        ),
        (
            "POST",
            "/repos/owner/repo/actions/workflows/ci.yml/dispatches",
            Some(json!({"ref": "main"})),
            false,
        ),
        (
            "POST",
            "/repos/owner/repo/git/refs",
            Some(json!({"ref": "refs/heads/extra"})),
            false,
        ),
        (
            "POST",
            "/repos/owner/repo/check-runs",
            Some(json!({"name": "extra"})),
            false,
        ),
        (
            "POST",
            "/repos/owner/repo/releases",
            Some(json!({"tag_name": "extra"})),
            false,
        ),
        (
            "POST",
            "/graphql",
            Some(json!({"query": "mutation {}"})),
            false,
        ),
    ] {
        let bytes = body
            .map(|body| serde_json::to_vec(&body).unwrap())
            .unwrap_or_default();
        let result = enforce_request(
            contract,
            Some(&binding),
            "Authorization",
            ContractRequest {
                method,
                target: path,
                headers: &headers,
                body: &bytes,
            },
        );
        assert_eq!(result.is_ok(), allowed, "{method} {path}: {result:?}");
    }
}

#[test]
fn issue_management_keeps_metadata_reads_and_evidence_comments_separate() {
    let service =
        ServiceDefinition::from_yaml(include_str!("../../cli/src/safeyolo/services/github.yaml"))
            .unwrap();
    let reader = &service.capabilities["read_work"];
    assert!(reader.contract.is_none());
    assert_eq!(reader.routes.len(), 2);
    for (route, path) in reader
        .routes
        .iter()
        .zip(["/repos/*/*/issues/*", "/repos/*/*/pulls/*"])
    {
        assert_eq!(route.methods, ["GET"]);
        assert_eq!(route.path, path);
    }
    let evidence = &service.capabilities["record_evidence"];
    assert_eq!(evidence.routes.len(), 1);
    assert_eq!(evidence.routes[0].methods, ["POST"]);
    assert_eq!(evidence.routes[0].path, "/repos/*/*/issues/*/comments");
    let binding: ContractBinding = serde_json::from_value(json!({
        "agent": "lens", "service": "github", "capability": "record_evidence",
        "template": "github.record_evidence.v1",
        "bound_values": {"owner": "owner", "repository": "repo"},
        "grantable_operations": ["record_evidence"]
    }))
    .unwrap();
    let headers = vec![("Content-Type".into(), "application/json".into())];
    for (method, target, body, allowed) in [
        (
            "POST",
            "/repos/owner/repo/issues/9/comments",
            json!({"body": "Evidence"}),
            true,
        ),
        ("GET", "/repos/owner/repo/issues/9", json!({}), false),
        (
            "POST",
            "/repos/owner/repo/issues",
            json!({"title": "Follow-up"}),
            false,
        ),
        (
            "PATCH",
            "/repos/owner/repo/issues/9",
            json!({"state": "closed"}),
            false,
        ),
    ] {
        let result = enforce_request(
            evidence.contract.as_ref().unwrap(),
            Some(&binding),
            "Authorization",
            ContractRequest {
                method,
                target,
                headers: &headers,
                body: &serde_json::to_vec(&body).unwrap(),
            },
        );
        assert_eq!(result.is_ok(), allowed, "{method} {target}: {result:?}");
    }
}

#[test]
fn github_yaml_effect_model_validates_covers_contracts_and_matches_all_regressions() {
    use safeyolo_proxy::services::effects::assessment::Permission;

    let service =
        ServiceDefinition::from_yaml(include_str!("../../cli/src/safeyolo/services/github.yaml"))
            .unwrap();
    let model = service
        .effect_model
        .as_ref()
        .expect("github.yaml must ship a reviewed effect_model");

    // Every grantable contract operation in every capability must have an enforcement mapping.
    for (cap_name, cap) in &service.capabilities {
        let Some(contract) = cap.contract.as_ref() else {
            continue;
        };
        for op in contract.grantable_operations() {
            assert!(
                model.enforcement.values().any(|mapping| {
                    mapping.capability == *cap_name && mapping.contract_operation_name() == op.name
                }),
                "missing effect_model.enforcement for {cap_name}/{}",
                op.name
            );
        }
    }

    assert!(!model.regressions.is_empty());
    for regression in &model.regressions {
        let permissions: Vec<_> = regression
            .grants
            .iter()
            .enumerate()
            .map(|(i, grant)| Permission::example(format!("{}:{i}", regression.name), grant))
            .collect();
        let assessed = model.assess(&service, &permissions).unwrap();
        assert!(
            assessed.unresolved_conditions.is_empty(),
            "{}: unexpected unresolved conditions: {:?}",
            regression.name,
            assessed.unresolved_conditions
        );
        for (i, (grant, expected)) in regression
            .grants
            .iter()
            .zip(&regression.expected)
            .enumerate()
        {
            let id = format!("{}:{i}", regression.name);
            let direct = assessed
                .direct
                .iter()
                .find(|entry| entry.permission.id == id)
                .unwrap();
            assert_eq!(direct.possible_effects, expected.possible_effects, "{id}");
            assert_eq!(direct.excluded_effects, expected.excluded_effects, "{id}");
            assert_eq!(
                model.observed_effects(grant),
                expected.observed_effects,
                "{id}"
            );
            assert_eq!(direct.scopes, expected.scopes, "{id}");
        }
        for (rule, expected_overlap) in &regression.rules {
            assert_eq!(
                assessed.rules[rule].overlap, *expected_overlap,
                "{}/{rule}",
                regression.name
            );
        }
    }
}
