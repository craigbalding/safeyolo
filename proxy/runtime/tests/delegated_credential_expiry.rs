//! Delegated credential expiry runs in process without application binaries.
#![cfg(target_os = "linux")]
use serde_json::json;
use std::time::Duration;

#[allow(dead_code)]
#[path = "../../tests/support/delegated_approvals.rs"]
mod delegation_fixture;
#[allow(dead_code)]
#[path = "../../tests/support/shared_approvals.rs"]
mod shared_approval_fixture;
#[path = "../../tests/test_owned_endpoint/mod.rs"]
mod test_owned_endpoint;
use delegation_fixture::*;
use shared_approval_fixture::*;

#[tokio::test]
async fn delegation_expiry_bounds_a_credential_grant_without_policy_reload() {
    let f = Fixture::new().await;
    let _backend = Backend(runs(&f));
    f.apply(
        &f.source()
            .replace("egress='prompt'", "egress='allow'")
            .replace("enabled=false", "enabled=true"),
    )
    .await;
    let header = format!("Authorization: Bearer {SECRET}\r\n");
    let blocked = f
        .request("worker", f.address, "GET", "/credential", &header)
        .await;
    assert_eq!(blocked.status, 428);
    let id = blocked.id();
    let canonical = f
        .admin("GET", &format!("/admin/approvals/{id}"), None)
        .await
        .json();
    let mut input = proposal(&f);
    input["delegation"]["scopes"] = json!([{"type":"credential","host":f.address.ip().to_string(),"fingerprints":canonical["action"]["credentials"]}]);
    let expiry = (time::OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .unwrap()
        + time::Duration::seconds(3))
    .format(&time::format_description::well_known::Rfc3339)
    .unwrap();
    input["delegation"]["expires_at"] = json!(expiry);
    delegate(&f, input).await;
    assert_eq!(
        decide(&f, "helper", &id, "approve", "run").await.status,
        200
    );
    let issued = assert_grant_readback(&f, &id, "run", true).await;
    assert_eq!(issued["result"]["issued_access"]["expires_at"], expiry);
    let observer = tokio::spawn(origin(f.origin.clone()));
    assert_eq!(
        f.request("worker", f.address, "POST", "/other-operation", &header)
            .await
            .status,
        200
    );
    observer.await.unwrap();
    let source = f.source();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let view = f
            .admin("GET", &format!("/admin/approvals/{id}"), None)
            .await
            .json();
        if view["grant_active"] == false {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "delegation expiry was not enforced"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        f.request("worker", f.address, "POST", "/other-operation", &header)
            .await
            .status,
        428
    );
    assert_eq!(
        decide(&f, "helper", &id, "approve", "run").await.status,
        409
    );
    assert_eq!(f.source(), source);
    assert_eq!(
        f.admin("GET", "/admin/approval-delegations", None)
            .await
            .json()["delegations"][0]["active"],
        false
    );
    no_origin(&f).await;
    f.stop().await;
}
