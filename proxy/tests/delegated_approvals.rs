//! Real native UDS/Admin/origin boundaries. These controlled run records are not
//! proof of guest isolation or model-visible reviewer attention.
#![cfg(target_os = "linux")]
use serde_json::{Value, json};
use std::{fs, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
#[path = "delegated_approvals/approval_results.rs"]
mod approval_results;
#[path = "delegated_approvals/collaboration.rs"]
mod collaboration;
#[path = "delegated_approvals/contract_binding.rs"]
mod contract_binding;
#[path = "delegated_approvals/coord_room.rs"]
mod coord_room;
#[path = "delegated_approvals/current_authority.rs"]
mod current_authority;
#[path = "support/operator_nats.rs"]
mod operator_nats;
#[path = "delegated_approvals/service_authorization.rs"]
mod service_authorization;
#[allow(dead_code)]
#[path = "support/shared_approvals.rs"]
mod shared_approval_fixture;
mod test_owned_endpoint;
use shared_approval_fixture::*;
const PEER_ID: &str = "ag-33333333333333333333333333333333";

struct Backend(std::process::Child);
impl Drop for Backend {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn runs(fixture: &Fixture) -> std::process::Child {
    bound_runs(
        fixture,
        "0123456789abcdef0123456789abcdef",
        &[
            ("worker", WORKER_ID),
            ("helper", HELPER_ID),
            ("peer", PEER_ID),
        ],
    )
}
fn bound_runs(fixture: &Fixture, generation: &str, agents: &[(&str, &str)]) -> std::process::Child {
    use std::os::unix::process::CommandExt;
    // Resolve the installed runtime before selecting the synthetic backend name.
    let selected = std::process::Command::new("python3")
        .args(["-c", "import sys; print(sys.executable)"])
        .output()
        .unwrap();
    assert!(selected.status.success());
    let python = std::str::from_utf8(&selected.stdout).unwrap().trim();
    let mut command = std::process::Command::new(python);
    command
        .arg0("runsc-sandbox")
        .args([
            "-c",
            "import time; time.sleep(300)",
            "boot",
            &format!("safeyolo-{generation}"),
            "--root",
        ])
        .arg(fixture.root.path().join("run"));
    let backend = command.spawn().unwrap();
    let pid = backend.id();
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let birth = stat
        .rsplit_once(')')
        .unwrap()
        .1
        .split_whitespace()
        .nth(19)
        .unwrap();
    let token = format!(
        "linux:{}:{pid}:{birth}",
        fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .unwrap()
            .trim()
    );
    for (name, id) in agents {
        let directory = fixture.root.path().join("agents").join(name);
        fs::create_dir_all(directory.join("config-share")).unwrap();
        fs::write(directory.join("runtime.json"),json!({"name":name,"agent_id":id,"run_id":generation,"state":"running","backend_pid":pid,"backend_token":token}).to_string()).unwrap();
        fs::write(
            directory.join("config-share/host-launch-context.json"),
            json!({"agent_id":id,"generation":generation}).to_string(),
        )
        .unwrap();
    }
    backend
}
fn proposal(fixture: &Fixture) -> Value {
    json!({"expected_revision":null,"delegation":{
        "reviewers":[{"name":"helper","agent_id":HELPER_ID},{"name":"peer","agent_id":PEER_ID}],
        "beneficiaries":[{"name":"worker","agent_id":WORKER_ID}],
        "scopes":[{"type":"network_egress","host":fixture.address.ip().to_string(),"ports":[fixture.address.port()],"all_ports":false,"actions":["request"]}],
        "expires_at":null,"grant_seconds":null,"gateway_once":true,"acknowledgment":null}})
}
async fn delegate(fixture: &Fixture, mut input: Value) -> (Value, String) {
    let preview = fixture
        .admin(
            "POST",
            "/admin/approval-delegations/local/preview",
            Some(input.clone()),
        )
        .await;
    assert_eq!(preview.status, 200, "{}", preview.json());
    let revision = preview.json()["revision"].as_str().unwrap().to_owned();
    input["delegation"] = preview.json()["after"].clone();
    input["delegation"]["acknowledgment"] = json!(revision);
    input["authority"] = preview.json()["authority"].clone();
    let applied = fixture
        .admin(
            "POST",
            "/admin/approval-delegations/local/apply",
            Some(input.clone()),
        )
        .await;
    assert_eq!(applied.status, 200, "{}", applied.json());
    (input, revision)
}

#[tokio::test]
async fn approval_preview_shows_scoped_deciding_effects_without_inventing_guest_control() {
    let f = Fixture::new().await;
    let _backend = Backend(runs(&f));
    let preview = f
        .admin(
            "POST",
            "/admin/approval-delegations/local/preview",
            Some(proposal(&f)),
        )
        .await
        .json();
    let report = &preview["authority"]["considered"];
    let proposed = report["proposed_facts"].as_array().unwrap();
    assert!(
        report["after"]["effects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|effect| proposed
                .iter()
                .any(|fact| fact["fact_id"] == effect["fact_id"]
                    && fact["capability"]["type"] == "approval_decision"
                    && fact["capability"]["scopes"][0]["ports"] == json!([f.address.port()])))
    );
    assert!(
        report["after"]["common_control"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        proposed
            .iter()
            .all(|fact| fact["capability"]["type"] != "guest_admin")
    );
    f.stop().await;
}
async fn decide(f: &Fixture, reviewer: &str, id: &str, decision: &str, option: &str) -> Reply {
    f.agent(
        reviewer,
        "POST",
        &format!("/approvals/{id}/resolve"),
        Some(json!({"delegation":"local","decision":decision,"option":option})),
    )
    .await
}
async fn origin(listener: Arc<tokio::net::TcpListener>) -> Vec<u8> {
    origin_with_status(listener, 200).await
}
async fn origin_with_status(listener: Arc<tokio::net::TcpListener>, status: u16) -> Vec<u8> {
    let (mut stream, _) = timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut bytes = vec![];
    while !bytes.windows(4).any(|w| w == b"\r\n\r\n") {
        let mut buffer = [0; 2048];
        let n = stream.read(&mut buffer).await.unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buffer[..n]);
    }
    stream
        .write_all(
            format!(
                "HTTP/1.1 {status} Fixture\r\nContent-Length: 6\r\nConnection: close\r\n\r\norigin"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    bytes
}
async fn no_origin(f: &Fixture) {
    assert!(
        timeout(Duration::from_millis(30), f.origin.accept())
            .await
            .is_err(),
        "forbidden origin effect"
    );
}

#[tokio::test]
async fn delegated_network_race_retry_revocation_and_same_name_controls() {
    let f = Fixture::new().await;
    let backend = runs(&f);
    let _backend = Backend(backend);
    let blocked = f.network("worker", f.address).await;
    assert_eq!(blocked.status, 428);
    let id = blocked.id();
    no_origin(&f).await;
    let before = f.source();
    let invalid = f
        .admin(
            "POST",
            "/admin/approval-delegations/local/apply",
            Some(proposal(&f)),
        )
        .await;
    assert_eq!(invalid.status, 409);
    assert_eq!(f.source(), before);
    let (input, revision) = delegate(&f, proposal(&f)).await;
    let view = f
        .agent("helper", "GET", &format!("/approvals/{id}"), None)
        .await;
    assert_eq!(view.status, 200, "{}", view.json());
    assert_eq!(view.json()["choices"][0]["option"], "run");
    assert_eq!(view.json()["observed"]["agent_id"], WORKER_ID);
    let foreign = f.network("helper", f.address).await.id();
    assert_eq!(
        f.agent("peer", "GET", &format!("/approvals/{foreign}"), None)
            .await
            .status,
        404
    );
    let widened=f.agent("helper","POST",&format!("/approvals/{id}/resolve"),Some(json!({"decision":"approve","delegation":"local","option":"run","host":"other.invalid"}))).await;
    assert_eq!(widened.status, 400);
    let (one, two) = tokio::join!(
        decide(&f, "helper", &id, "approve", "run"),
        decide(&f, "peer", &id, "approve", "run")
    );
    assert_eq!(one.status, 200, "{}", one.json());
    assert_eq!(two.status, 200, "{}", two.json());
    let grants = f
        .admin("GET", "/admin/approval-delegations", None)
        .await
        .json();
    assert_eq!(
        grants["issued_access"].as_array().unwrap().len(),
        1,
        "{grants}"
    );
    assert_eq!(grants["issued_access"][0]["active"], true);
    let observer = tokio::spawn(origin(f.origin.clone()));
    assert_eq!(f.network("worker", f.address).await.status, 200);
    assert!(
        String::from_utf8(observer.await.unwrap())
            .unwrap()
            .starts_with("GET /marker ")
    );
    assert_eq!(f.network("helper", f.address).await.status, 428);
    assert_eq!(
        f.request("worker", f.address, "CONNECT", "/", "")
            .await
            .status,
        428
    );
    no_origin(&f).await;
    let revoked = f
        .admin(
            "POST",
            "/admin/approval-delegations/local/revoke",
            Some(json!({"expected_revision":revision})),
        )
        .await;
    assert_eq!(revoked.status, 200, "{}", revoked.json());
    assert_eq!(f.network("worker", f.address).await.status, 428);
    no_origin(&f).await;
    // Recreating an identical named delegation must not restore its old grant.
    delegate(&f, input).await;
    assert_eq!(f.network("worker", f.address).await.status, 428);
    no_origin(&f).await;
    let pending = f.network("worker", f.address).await.id();
    let changed = f
        .root
        .path()
        .join("agents/worker/config-share/host-launch-context.json");
    fs::write(
        changed,
        json!({"agent_id":WORKER_ID,"generation":"fedcba9876543210fedcba9876543210"}).to_string(),
    )
    .unwrap();
    assert_eq!(
        decide(&f, "helper", &pending, "approve", "run")
            .await
            .status,
        409
    );
    f.stop().await;
}

#[tokio::test]
async fn invalid_bounds_self_benefit_and_deferral_preserve_operator_fallback() {
    let f = Fixture::new().await;
    let backend = runs(&f);
    let _backend = Backend(backend);
    let pristine = f.source();
    for mutation in [
        "missing_ports",
        "self",
        "credential_method",
        "unknown",
        "stale_identity",
    ] {
        let mut input = proposal(&f);
        match mutation {
            "missing_ports" => {
                input["delegation"]["scopes"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("ports");
            }
            "self" => {
                input["delegation"]["reviewers"][0] = json!({"name":"worker","agent_id":WORKER_ID})
            }
            "credential_method" => {
                input["delegation"]["scopes"] = json!([{"type":"credential","host":"owned.invalid","fingerprints":["hmac:test"],"method":"GET"}])
            }
            "unknown" => input["delegation"]["lifetime"] = json!("once"),
            _ => input["delegation"]["beneficiaries"][0]["agent_id"] = json!("ag-recreated"),
        }
        assert_eq!(
            f.admin(
                "POST",
                "/admin/approval-delegations/local/preview",
                Some(input)
            )
            .await
            .status,
            409,
            "{mutation}"
        );
        assert_eq!(f.source(), pristine);
    }
    delegate(&f, proposal(&f)).await;
    let id = f.network("worker", f.address).await.id();
    assert_eq!(decide(&f, "helper", &id, "defer", "run").await.status, 200);
    assert_eq!(
        f.admin("GET", "/admin/approvals", None).await.json()["approvals"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(decide(&f, "helper", &id, "reject", "run").await.status, 200);
    assert!(
        f.admin("GET", "/admin/approvals", None).await.json()["approvals"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(!f.source().contains("expires ="));
    assert_eq!(f.resolve(&id, "approve").await.json()["status"], "rejected");
    assert_eq!(f.network("worker", f.address).await.status, 428);
    no_origin(&f).await;
    f.stop().await;
}

#[tokio::test]
async fn reciprocal_warning_changes_require_a_new_acknowledgment() {
    let f = Fixture::new().await;
    let _backend = Backend(runs(&f));
    let forward = proposal(&f);
    let preview = f
        .admin(
            "POST",
            "/admin/approval-delegations/local/preview",
            Some(forward.clone()),
        )
        .await
        .json();
    assert!(!preview["warnings"].to_string().contains("reciprocal"));
    let mut stale = forward.clone();
    stale["delegation"] = preview["after"].clone();
    stale["delegation"]["acknowledgment"] = preview["revision"].clone();
    stale["authority"] = preview["authority"].clone();

    let mut reverse = proposal(&f);
    reverse["delegation"]["reviewers"] = forward["delegation"]["beneficiaries"].clone();
    reverse["delegation"]["beneficiaries"] = forward["delegation"]["reviewers"].clone();
    let checked = f
        .admin(
            "POST",
            "/admin/approval-delegations/reverse/preview",
            Some(reverse.clone()),
        )
        .await;
    assert_eq!(checked.status, 200, "{}", checked.json());
    let checked = checked.json();
    assert!(!checked["warnings"].to_string().contains("reciprocal"));
    reverse["delegation"] = checked["after"].clone();
    reverse["delegation"]["acknowledgment"] = checked["revision"].clone();
    reverse["authority"] = checked["authority"].clone();
    assert_eq!(
        f.admin(
            "POST",
            "/admin/approval-delegations/reverse/apply",
            Some(reverse.clone())
        )
        .await
        .status,
        200
    );
    let saved = f.source();
    let refused = f
        .admin(
            "POST",
            "/admin/approval-delegations/local/apply",
            Some(stale),
        )
        .await;
    assert_eq!(refused.status, 409, "{}", refused.json());
    assert_eq!(f.source(), saved);
    let blocked = f.network("worker", f.address).await;
    assert_eq!(blocked.status, 428);
    let id = blocked.id();
    assert_eq!(
        f.agent("helper", "GET", &format!("/approvals/{id}"), None)
            .await
            .status,
        404
    );
    no_origin(&f).await;

    let fresh = f
        .admin(
            "POST",
            "/admin/approval-delegations/local/preview",
            Some(forward.clone()),
        )
        .await
        .json();
    assert!(fresh["warnings"].to_string().contains("reciprocal"));
    assert_ne!(fresh["revision"], preview["revision"]);
    let (mut forward, revision) = delegate(&f, forward).await;

    // Acknowledge the reverse relationship too. Updating one acknowledgment
    // must not create a dependency cycle between the two delegations.
    reverse["expected_revision"] = checked["revision"].clone();
    reverse["delegation"]["definition_revisions"] = json!({});
    reverse["delegation"]["acknowledgment"] = Value::Null;
    let checked = f
        .admin(
            "POST",
            "/admin/approval-delegations/reverse/preview",
            Some(reverse.clone()),
        )
        .await;
    assert_eq!(checked.status, 200, "{}", checked.json());
    reverse["delegation"] = checked.json()["after"].clone();
    reverse["delegation"]["acknowledgment"] = checked.json()["revision"].clone();
    reverse["authority"] = checked.json()["authority"].clone();
    assert_eq!(
        f.admin(
            "POST",
            "/admin/approval-delegations/reverse/apply",
            Some(reverse)
        )
        .await
        .status,
        200
    );
    f.apply(&format!(
        "{}\n[hosts.'unrelated.invalid']\negress='deny'\n",
        f.source()
    ))
    .await;
    forward["expected_revision"] = json!(revision);
    let unchanged = f
        .admin(
            "POST",
            "/admin/approval-delegations/local/preview",
            Some(forward),
        )
        .await;
    assert_eq!(unchanged.status, 200, "{}", unchanged.json());
    assert_eq!(unchanged.json()["revision"], revision);

    assert_eq!(
        decide(&f, "helper", &id, "approve", "run").await.status,
        200
    );
    let observer = tokio::spawn(origin(f.origin.clone()));
    assert_eq!(f.network("worker", f.address).await.status, 200);
    observer.await.unwrap();
    let blocked = f.network("helper", f.address).await;
    assert_eq!(blocked.status, 428);
    let resolved = f
        .agent(
            "worker",
            "POST",
            &format!("/approvals/{}/resolve", blocked.id()),
            Some(json!({"delegation":"reverse","decision":"approve","option":"run"})),
        )
        .await;
    assert_eq!(resolved.status, 200, "{}", resolved.json());
    let observer = tokio::spawn(origin(f.origin.clone()));
    assert_eq!(f.network("helper", f.address).await.status, 200);
    observer.await.unwrap();
    f.stop().await;
}

#[tokio::test]
async fn unrepresentable_grant_lifetimes_are_rejected_before_mutation() {
    let mut f = Fixture::new().await;
    let _backend = Backend(runs(&f));
    let mut input = proposal(&f);
    // Long representable choices and the usual short expiry both support a
    // canonical reviewer read, decision and the intended origin request.
    for seconds in [60, 1_000_000_000_u64] {
        input["delegation"]["grant_seconds"] = json!(seconds);
        input["delegation"]["acknowledgment"] = Value::Null;
        let (applied, revision) = delegate(&f, input).await;
        input = applied;
        input["expected_revision"] = json!(revision);
        let blocked = f.network("worker", f.address).await;
        assert_eq!(blocked.status, 428);
        let id = blocked.id();
        no_origin(&f).await;
        let read = f
            .agent("helper", "GET", &format!("/approvals/{id}"), None)
            .await;
        assert_eq!(read.status, 200, "{}", read.json());
        let approved = decide(&f, "helper", &id, "approve", "run").await;
        assert_eq!(approved.status, 200, "{}", approved.json());
        let issued = assert_grant_readback(&f, &id, "run", true).await;
        assert!(issued["result"]["issued_access"]["expires_at"].is_string());
        let observer = tokio::spawn(origin(f.origin.clone()));
        assert_eq!(f.network("worker", f.address).await.status, 200);
        let bytes = observer.await.unwrap();
        assert!(String::from_utf8(bytes).unwrap().contains("GET /marker "));
    }

    let saved = f.source();
    for seconds in [0, 1_000_000_000_000, i64::MAX as u64, u64::MAX] {
        let mut invalid = input.clone();
        invalid["delegation"]["grant_seconds"] = json!(seconds);
        for operation in ["preview", "apply"] {
            let refused = f
                .admin(
                    "POST",
                    &format!("/admin/approval-delegations/local/{operation}"),
                    Some(invalid.clone()),
                )
                .await;
            assert_eq!(refused.status, 409, "{seconds}: {}", refused.json());
            assert!(refused.json().to_string().contains("grant_seconds"));
            assert_eq!(f.source(), saved);
        }
    }

    // Direct policy edits and file reloads use the same semantic check. An
    // invalid lifetime must be diagnosed before an old acknowledgment.
    let mut document: toml_edit::DocumentMut = saved.parse().unwrap();
    let mut invalid = input["delegation"].clone();
    invalid["grant_seconds"] = json!(1_000_000_000_000_u64);
    document["approval_delegations"]["local"] = toml_edit::value(invalid.to_string());
    let source = document.to_string();
    let refused = f
        .admin(
            "PUT",
            "/admin/policy/baseline",
            Some(json!({"source":source})),
        )
        .await;
    assert_eq!(refused.status, 400, "{}", refused.json());
    assert!(refused.json().to_string().contains("grant_seconds"));
    assert_eq!(f.source(), saved);
    let path = f.root.path().join("policy.toml");
    fs::write(&path, source).unwrap();
    let refused = f.proxy.reload(f.config.clone()).await;
    fs::write(&path, &saved).unwrap();
    assert!(refused.unwrap_err().to_string().contains("grant_seconds"));
    let observer = tokio::spawn(origin(f.origin.clone()));
    assert_eq!(f.network("worker", f.address).await.status, 200);
    observer.await.unwrap();
    f.stop().await;
}

#[tokio::test]
async fn delegated_credentials_are_run_scoped_and_never_change_the_shared_baseline() {
    let f = Fixture::new().await;
    let backend = runs(&f);
    let _backend = Backend(backend);
    let mut source = f
        .source()
        .replace("egress='prompt'", "egress='deny'")
        .replace("enabled=false", "enabled=true");
    for agent in ["worker", "helper", "peer"] {
        source.push_str(&format!(
            "\n[agents.{agent}.hosts.'{}']\negress='allow'\n",
            f.address
        ));
    }
    f.apply(&source).await;
    let header = format!("Authorization: Bearer {SECRET}\r\n");
    let blocked = f
        .request("worker", f.address, "GET", "/credential", &header)
        .await;
    assert_eq!(
        blocked.status,
        428,
        "{}",
        String::from_utf8_lossy(&blocked.body)
    );
    let id = blocked.id();
    no_origin(&f).await;
    let canonical = f
        .admin("GET", &format!("/admin/approvals/{id}"), None)
        .await
        .json();
    assert_eq!(canonical["action"]["kind"], "credential_allow");
    let mut input = proposal(&f);
    input["delegation"]["scopes"] = json!([{"type":"credential","host":f.address.ip().to_string(),"fingerprints":canonical["action"]["credentials"]}]);
    delegate(&f, input).await;
    let view = f
        .agent("helper", "GET", &format!("/approvals/{id}"), None)
        .await;
    assert_eq!(view.status, 200, "{}", view.json());
    assert!(!String::from_utf8_lossy(&view.body).contains(SECRET));
    assert_eq!(
        decide(&f, "helper", &id, "approve", "run").await.status,
        200
    );
    let observer = tokio::spawn(origin(f.origin.clone()));
    assert_eq!(
        f.request("worker", f.address, "POST", "/different-operation", &header)
            .await
            .status,
        200
    );
    assert!(
        String::from_utf8(observer.await.unwrap())
            .unwrap()
            .contains(SECRET)
    );
    // The supported credential grant covers all methods and paths at this host.
    // Possession by a reviewer or another worker is not deciding authority.
    assert_eq!(
        f.request("helper", f.address, "GET", "/credential", &header)
            .await
            .status,
        428
    );
    assert_eq!(
        f.request("peer", f.address, "GET", "/credential", &header)
            .await
            .status,
        428
    );
    no_origin(&f).await;
    let policy: toml::Value = toml::from_str(&f.source()).unwrap();
    assert!(
        policy["hosts"][f.address.to_string()]
            .get("allow")
            .is_none()
    );
    let f = f.restart().await;
    let observer = tokio::spawn(origin(f.origin.clone()));
    assert_eq!(
        f.request("worker", f.address, "GET", "/credential", &header)
            .await
            .status,
        200
    );
    observer.await.unwrap();
    let state = f.root.path().join("agents/worker/runtime.json");
    let mut run: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    run["state"] = json!("stopped");
    fs::write(&state, run.to_string()).unwrap();
    assert_eq!(
        f.request("worker", f.address, "GET", "/credential", &header)
            .await
            .status,
        428
    );
    no_origin(&f).await;
    f.stop().await;
}

async fn assert_grant_readback(f: &Fixture, id: &str, option: &str, active: bool) -> Value {
    let canonical = f
        .admin("GET", &format!("/admin/approvals/{id}"), None)
        .await
        .json();
    assert_eq!(canonical["status"], "approved", "{canonical}");
    assert_eq!(canonical["grant_active"], active, "{canonical}");
    let before = f.source();
    let repeated = decide(f, "peer", id, "approve", option).await;
    assert_eq!(repeated.status, 200, "{}", repeated.json());
    assert_eq!(repeated.json()["status"], "approved");
    assert_eq!(repeated.json()["grant_active"], active);
    assert_eq!(
        f.source(),
        before,
        "terminal resolution issued access again"
    );
    canonical
}

#[tokio::test]
async fn removed_run_grants_keep_the_approved_decision_without_restoring_access() {
    for kind in ["network_grants", "credential_grants"] {
        let mut f = Fixture::new().await;
        let _backend = Backend(runs(&f));
        // The added requests exercise three saved-source states while the
        // accepted permission remains active; keep their fixture budget ample.
        f.apply(&f.source().replace("budget=40", "budget=400"))
            .await;
        let header = if kind == "credential_grants" {
            f.apply(
                &f.source()
                    .replace("egress='prompt'", "egress='allow'")
                    .replace("enabled=false", "enabled=true"),
            )
            .await;
            format!("Authorization: Bearer {SECRET}\r\n")
        } else {
            String::new()
        };
        let blocked = f
            .request("worker", f.address, "GET", "/marker", &header)
            .await;
        assert_eq!(blocked.status, 428);
        let id = blocked.id();
        let mut input = proposal(&f);
        if kind == "credential_grants" {
            let canonical = f
                .admin("GET", &format!("/admin/approvals/{id}"), None)
                .await
                .json();
            input["delegation"]["scopes"] = json!([{"type":"credential","host":f.address.ip().to_string(),"fingerprints":canonical["action"]["credentials"]}]);
        }
        delegate(&f, input).await;
        assert_eq!(
            decide(&f, "helper", &id, "approve", "run").await.status,
            200
        );
        let approved = assert_grant_readback(&f, &id, "run", true).await;
        let mut source: toml_edit::DocumentMut = f.source().parse().unwrap();
        assert!(
            source["agents"]["worker"][kind]
                .as_table_like_mut()
                .unwrap()
                .remove(approved["approval_id"].as_str().unwrap())
                .is_some()
        );
        let path = f.root.path().join("policy.toml");
        // A saved removal, unreadable source and rejected update leave the
        // published permission in force. Only activation revokes it.
        fs::write(&path, source.to_string()).unwrap();
        for saved in [Some("invalid = ["), None] {
            let observer = tokio::spawn(origin(f.origin.clone()));
            assert_eq!(
                f.request("worker", f.address, "GET", "/marker", &header)
                    .await
                    .status,
                200
            );
            observer.await.unwrap();
            if let Some(invalid) = saved {
                fs::write(&path, invalid).unwrap();
            } else {
                fs::remove_file(&path).unwrap();
            }
            assert!(f.proxy.reload_policy_if_changed().await.is_err());
        }
        let observer = tokio::spawn(origin(f.origin.clone()));
        assert_eq!(
            f.request("worker", f.address, "GET", "/marker", &header)
                .await
                .status,
            200
        );
        observer.await.unwrap();
        fs::write(&path, source.to_string()).unwrap();
        assert!(f.proxy.reload_policy_if_changed().await.unwrap());
        let removed = assert_grant_readback(&f, &id, "run", false).await;
        assert_eq!(removed["result"], approved["result"]);
        assert_eq!(
            f.request("worker", f.address, "GET", "/marker", &header)
                .await
                .status,
            428
        );
        no_origin(&f).await;
        f.stop().await;
    }
}

#[tokio::test]
async fn delegated_gateway_once_reserves_consumes_and_keeps_service_authorization_separate() {
    let f = Fixture::new().await;
    let backend = runs(&f);
    let _backend = Backend(backend);
    fs::write(f.root.path().join("services/fixture.yaml"),format!("schema_version: 1\nname: fixture\ndefault_host: {}\ncapabilities:\n  writer:\n    routes:\n      - methods: [POST, GET]\n        path: /write\nrisky_routes:\n  - path: /write\n    methods: [POST]\n    tactics: [impact]\n",f.address.ip())).unwrap();
    // Keep the finite grant-consumption/removal/expiry sequence within the
    // fixture's normal policy budget. Budget enforcement stays enabled.
    let mut source = f
        .source()
        .replace("egress='prompt'", "egress='allow'")
        .replace("budget=40", "budget=400");
    source.push_str(&format!("\n[hosts.'{}']\nservice='fixture'\n[agents.worker.services.fixture]\ncapability='writer'\naccount='agent'\n[[risk]]\naccount='agent'\ntactics=['impact']\ndecision='require_approval'\n",f.address.ip()));
    fs::write(f.root.path().join("policy.toml"), source).unwrap();
    let f = f.restart().await;
    let services = f
        .agent("worker", "GET", "/gateway/services", None)
        .await
        .json();
    let token = services["authorized"]["fixture"]["token"]
        .as_str()
        .expect("worker service token");
    let header = format!("Authorization: Bearer {token}\r\n");
    let blocked = f
        .request("worker", f.address, "POST", "/write", &header)
        .await;
    assert_eq!(
        blocked.status,
        428,
        "{}",
        String::from_utf8_lossy(&blocked.body)
    );
    let id = blocked.id();
    no_origin(&f).await;
    let mut input = proposal(&f);
    input["delegation"]["scopes"] = json!([{"type":"gateway_route","service":"fixture","capability":"writer","binding_id":null,"method":"POST","path":"/write"}]);
    input["delegation"]["scopes"][0]["method"] = json!("M-SEARCH2");
    assert_eq!(
        f.admin(
            "POST",
            "/admin/approval-delegations/local/preview",
            Some(input.clone())
        )
        .await
        .status,
        200
    );
    input["delegation"]["scopes"][0]["method"] = json!("POST");
    // A service name alone cannot authorize another capability or binding.
    for (field, wrong) in [
        ("service", "missing"),
        ("capability", "reader"),
        ("binding_id", "foreign-binding"),
    ] {
        let mut negative = input.clone();
        negative["delegation"]["scopes"][0][field] = json!(wrong);
        let preview = f
            .admin(
                "POST",
                "/admin/approval-delegations/local/preview",
                Some(negative.clone()),
            )
            .await;
        if preview.status == 200 {
            let (_, revision) = delegate(&f, negative).await;
            assert_eq!(
                decide(&f, "helper", &id, "approve", "run").await.status,
                409,
                "{field}"
            );
            assert_eq!(
                f.admin(
                    "POST",
                    "/admin/approval-delegations/local/revoke",
                    Some(json!({"expected_revision":revision}))
                )
                .await
                .status,
                200
            );
        } else {
            assert_eq!(preview.status, 409);
        }
        no_origin(&f).await;
    }
    let (_, revision) = delegate(&f, input).await;
    // An unrelated peer's network edit cannot require a fresh operator
    // acknowledgment of this service envelope.
    f.apply(&format!(
        "{}\n[agents.peer.hosts.'other.invalid']\negress='allow'\n",
        f.source().replace(
            "[agents.helper]",
            "[agents.helper]\nmounts=['/tmp:/unrelated:ro']"
        )
    ))
    .await;
    let inventory = f
        .admin("GET", "/admin/approval-delegations", None)
        .await
        .json();
    assert_eq!(inventory["delegations"][0]["revision"], revision);
    assert_eq!(inventory["delegations"][0]["active"], true);
    assert_eq!(
        f.agent("helper", "GET", &format!("/approvals/{id}"), None)
            .await
            .status,
        200
    );
    assert_eq!(
        decide(&f, "helper", &id, "approve", "delegated_once")
            .await
            .status,
        200
    );
    let approved = assert_grant_readback(&f, &id, "delegated_once", true).await;
    let inspected = f
        .admin(
            "POST",
            "/admin/approval-delegations/inspection/preview",
            Some(proposal(&f)),
        )
        .await;
    assert_eq!(inspected.status, 200, "{}", inspected.json());
    let report = inspected.json();
    assert!(
        report["authority"]["considered"]["snapshots"][0]["facts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|fact| fact["source_type"] == "gateway_grant"
                && fact["current"] == true
                && fact["capability"]["permission"]["service"] == "fixture"
                && fact["capability"]["permission"]["method"] == "POST"
                && fact["capability"]["permission"]["path"] == "/write"
                && fact["holder"]["agent_id"] == WORKER_ID)
    );
    assert!(!report.to_string().contains(token));
    // Read the current service view before retrying the approved route.
    let current = f
        .agent("worker", "GET", "/gateway/services", None)
        .await
        .json();
    let token = current["authorized"]["fixture"]["token"].as_str().unwrap();
    let header = format!("Authorization: Bearer {token}\r\n");
    let failed_origin = tokio::spawn(origin_with_status(f.origin.clone(), 500));
    assert_eq!(
        f.request("worker", f.address, "POST", "/write", &header)
            .await
            .status,
        500
    );
    assert!(
        String::from_utf8(failed_origin.await.unwrap())
            .unwrap()
            .starts_with("POST /write ")
    );
    no_origin(&f).await; // An uncertain upstream write is never replayed.
    assert_eq!(
        assert_grant_readback(&f, &id, "delegated_once", true).await["result"],
        approved["result"]
    );
    let (accepted, release) = tokio::sync::oneshot::channel();
    let listener = f.origin.clone();
    let (finish, finished) = tokio::sync::oneshot::channel();
    let observer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = [0; 4096];
        let n = stream.read(&mut bytes).await.unwrap();
        accepted.send(bytes[..n].to_vec()).unwrap();
        finished.await.unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });
    let first = f.request("worker", f.address, "POST", "/write", &header);
    let concurrency = async {
        let bytes = timeout(Duration::from_secs(5), release)
            .await
            .expect("first request did not reach the origin")
            .unwrap();
        assert!(String::from_utf8_lossy(&bytes).starts_with("POST /write "));
        assert!(!String::from_utf8_lossy(&bytes).contains(token));
        assert_eq!(
            f.request("worker", f.address, "POST", "/write", &header)
                .await
                .status,
            428
        );
        finish.send(()).unwrap();
    };
    let (first, ()) = tokio::join!(first, concurrency);
    assert_eq!(first.status, 200);
    observer.await.unwrap();
    let consumed = assert_grant_readback(&f, &id, "delegated_once", false).await;
    assert_eq!(consumed["result"], approved["result"]);
    let source: toml::Value = toml::from_str(&f.source()).unwrap();
    assert!(
        source["agents"]["worker"]
            .get("grants")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .all(|grant| grant.get("grant_id").and_then(toml::Value::as_str)
                != approved["result"]["grant_id"].as_str())
    );
    let refreshed = f
        .agent("worker", "GET", "/gateway/services", None)
        .await
        .json();
    let header = format!(
        "Authorization: Bearer {}\r\n",
        refreshed["authorized"]["fixture"]["token"]
            .as_str()
            .unwrap()
    );
    assert_eq!(
        f.request("worker", f.address, "POST", "/write", &header)
            .await
            .status,
        428
    );
    assert!(
        f.agent("helper", "GET", "/gateway/services", None)
            .await
            .json()["authorized"]["fixture"]
            .is_null()
    );
    assert_eq!(
        f.request("helper", f.address, "POST", "/write", &header)
            .await
            .status,
        403
    );
    no_origin(&f).await;
    for disposition in ["removed", "expired"] {
        if disposition == "expired" {
            let row = f
                .admin("GET", "/admin/approval-delegations", None)
                .await
                .json()["delegations"][0]
                .clone();
            let mut input =
                json!({"expected_revision":row["revision"],"delegation":row["delegation"]});
            input["delegation"]["grant_seconds"] = json!(2);
            delegate(&f, input).await;
        }
        let refreshed = f
            .agent("worker", "GET", "/gateway/services", None)
            .await
            .json();
        let header = format!(
            "Authorization: Bearer {}\r\n",
            refreshed["authorized"]["fixture"]["token"]
                .as_str()
                .unwrap()
        );
        let blocked = f
            .request("worker", f.address, "POST", "/write", &header)
            .await;
        assert_eq!(
            blocked.status,
            428,
            "{}",
            String::from_utf8_lossy(&blocked.body)
        );
        let id = blocked.id();
        assert_eq!(
            decide(&f, "helper", &id, "approve", "run").await.status,
            200
        );
        let approved = assert_grant_readback(&f, &id, "run", true).await;
        let grant_id = approved["result"]["grant_id"].as_str().unwrap();
        if disposition == "removed" {
            assert_eq!(
                f.admin("DELETE", &format!("/admin/gateway/grants/{grant_id}"), None)
                    .await
                    .status,
                200
            );
        } else {
            let deadline = std::time::Instant::now() + Duration::from_secs(4);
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
                    "gateway grant_seconds was not enforced"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        let inactive = assert_grant_readback(&f, &id, "run", false).await;
        assert_eq!(inactive["result"], approved["result"]);
        let refreshed = f
            .agent("worker", "GET", "/gateway/services", None)
            .await
            .json();
        let header = format!(
            "Authorization: Bearer {}\r\n",
            refreshed["authorized"]["fixture"]["token"]
                .as_str()
                .unwrap()
        );
        assert_eq!(
            f.request("worker", f.address, "POST", "/write", &header)
                .await
                .status,
            428
        );
        no_origin(&f).await;
    }
    // Loading a changed service definition invalidates the acknowledged
    // envelope, including across proxy restart with the same names and run.
    let definition = f.root.path().join("services/fixture.yaml");
    let changed = fs::read_to_string(&definition)
        .unwrap()
        .replace("[POST, GET]", "[POST, GET, DELETE]");
    fs::write(definition, changed).unwrap();
    let f = f.restart().await;
    assert_eq!(
        f.admin("GET", "/admin/approval-delegations", None)
            .await
            .json()["delegations"][0]["active"],
        false
    );
    f.stop().await;
}

#[tokio::test]
async fn preview_warns_when_worker_can_write_reviewer_codex_configuration() {
    let f = Fixture::new().await;
    let _backend = Backend(runs(&f));
    let target = f.root.path().join("agents/helper/home/.codex");
    fs::create_dir_all(&target).unwrap();
    let source = f.source().replace(
        "[agents.worker]",
        &format!(
            "[agents.worker]\nmounts=[{}]\n",
            json!(format!("{}:/reviewer-config", target.display()))
        ),
    );
    f.apply(&source).await;
    let view = f
        .admin(
            "POST",
            "/admin/approval-delegations/local/preview",
            Some(proposal(&f)),
        )
        .await
        .json();
    assert!(
        view["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|warning| warning.as_str().unwrap().contains(".codex")),
        "{view}"
    );
    f.stop().await;
}

#[tokio::test]
async fn same_connection_rechecks_revocation_and_the_current_run() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, client::conn::http1};
    use hyper_util::rt::TokioIo;
    let f = Fixture::new().await;
    let _backend = Backend(runs(&f));
    let (_, revision) = delegate(&f, proposal(&f)).await;
    let id = f.network("worker", f.address).await.id();
    assert_eq!(
        decide(&f, "helper", &id, "approve", "run").await.status,
        200
    );
    let stream = tokio::net::UnixStream::connect(f.root.path().join("worker.sock"))
        .await
        .unwrap();
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await.unwrap();
    let connection = tokio::spawn(connection);
    let listener = f.origin.clone();
    let observer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = [0; 4096];
        assert!(stream.read(&mut bytes).await.unwrap() > 0);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    });
    let request = || {
        Request::builder()
            .uri(format!("http://{}/marker", f.address))
            .header("Host", f.address.to_string())
            .body(Full::new(Bytes::new()))
            .unwrap()
    };
    let reply = sender.send_request(request()).await.unwrap();
    assert_eq!(reply.status(), 200);
    reply.into_body().collect().await.unwrap();
    observer.await.unwrap();
    assert_eq!(
        f.admin(
            "POST",
            "/admin/approval-delegations/local/revoke",
            Some(json!({"expected_revision":revision}))
        )
        .await
        .status,
        200
    );
    let reply = sender.send_request(request()).await.unwrap();
    assert_eq!(reply.status(), 428);
    reply.into_body().collect().await.unwrap();
    let path = f.root.path().join("agents/worker/runtime.json");
    let mut run: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    run["state"] = json!("stopping");
    fs::write(path, run.to_string()).unwrap();
    let reply = sender.send_request(request()).await.unwrap();
    assert_eq!(reply.status(), 403);
    reply.into_body().collect().await.unwrap();
    drop(sender);
    connection.await.unwrap().unwrap();
    no_origin(&f).await;
    f.stop().await;
}

#[tokio::test]
async fn expiry_explicit_denial_and_independent_permission_have_distinct_effects() {
    let f = Fixture::new().await;
    let _backend = Backend(runs(&f));
    let mut input = proposal(&f);
    input["delegation"]["grant_seconds"] = json!(1);
    let (mut input, revision) = delegate(&f, input).await;
    let id = f.network("worker", f.address).await.id();
    assert_eq!(
        decide(&f, "helper", &id, "approve", "run").await.status,
        200
    );
    let observer = tokio::spawn(origin(f.origin.clone()));
    assert_eq!(f.network("worker", f.address).await.status, 200);
    observer.await.unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        let view = f
            .admin("GET", "/admin/approval-delegations", None)
            .await
            .json();
        if view["issued_access"][0]["active"] == false {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "grant did not expire at authorization boundary"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(f.network("worker", f.address).await.status, 428);
    no_origin(&f).await;
    assert_grant_readback(&f, &id, "run", false).await;
    input["expected_revision"] = json!(revision);
    input["delegation"]["grant_seconds"] = Value::Null;
    input["delegation"]["definition_revisions"] = json!({});
    let (_, revision) = delegate(&f, input).await;
    let id = f.network("worker", f.address).await.id();
    f.apply(&f.source().replace("egress='prompt'", "egress='deny'"))
        .await;
    assert_eq!(
        decide(&f, "helper", &id, "approve", "run").await.status,
        409
    );
    assert_eq!(f.network("worker", f.address).await.status, 403);
    no_origin(&f).await;
    // A separately issued operator permission survives delegation revocation.
    f.apply(&f.source().replace("egress='deny'", "egress='allow'"))
        .await;
    assert_eq!(
        f.admin(
            "POST",
            "/admin/approval-delegations/local/revoke",
            Some(json!({"expected_revision":revision}))
        )
        .await
        .status,
        200
    );
    let observer = tokio::spawn(origin(f.origin.clone()));
    assert_eq!(f.network("worker", f.address).await.status, 200);
    observer.await.unwrap();
    f.stop().await;
}

#[tokio::test]
async fn network_decision_cannot_union_two_partial_delegations() {
    let f = Fixture::new().await;
    let _backend = Backend(runs(&f));
    let id = f.network("worker", f.address).await.id();
    let mut one = proposal(&f);
    one["delegation"]["scopes"][0]["actions"] = json!(["connect"]);
    let (mut one, revision) = delegate(&f, one).await;
    let mut two = one.clone();
    two["delegation"]["scopes"][0]["actions"] = json!(["request"]);
    two["delegation"]["scopes"][0]["ports"] = json!([if f.address.port() == 65535 {
        65534
    } else {
        f.address.port() + 1
    }]);
    two["expected_revision"] = Value::Null;
    two["delegation"]["acknowledgment"] = Value::Null;
    let preview = f
        .admin(
            "POST",
            "/admin/approval-delegations/other/preview",
            Some(two.clone()),
        )
        .await
        .json();
    two["delegation"] = preview["after"].clone();
    two["delegation"]["acknowledgment"] = preview["revision"].clone();
    two["authority"] = preview["authority"].clone();
    assert_eq!(
        f.admin("POST", "/admin/approval-delegations/other/apply", Some(two))
            .await
            .status,
        200
    );
    assert_eq!(
        f.agent("helper", "GET", &format!("/approvals/{id}"), None)
            .await
            .status,
        404
    );
    assert_eq!(
        decide(&f, "helper", &id, "approve", "run").await.status,
        409
    );
    no_origin(&f).await;
    one["expected_revision"] = json!(revision);
    one["delegation"]["scopes"][0]["actions"] = json!(["request"]);
    delegate(&f, one).await;
    assert_eq!(
        decide(&f, "helper", &id, "approve", "run").await.status,
        200
    );
    let observer = tokio::spawn(origin(f.origin.clone()));
    assert_eq!(f.network("worker", f.address).await.status, 200);
    observer.await.unwrap();
    f.stop().await;
}

async fn native(f: &Fixture, args: &[&str]) -> std::process::Output {
    timeout(
        Duration::from_secs(15),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_safeyolo"))
            .arg("--instance-dir")
            .arg(f.root.path())
            .args(args)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap()
}

#[tokio::test]
async fn host_gateway_credential_approval_keeps_its_token_and_reaches_subscription_renewal() {
    use safeyolo_proxy::credentials::{Credential, Secret, SubscriptionClient, Vault};
    let mut f = Fixture::new().await;
    let _backend = Backend(runs(&f));
    fs::write(f.root.path().join("config.toml"), format!(
        "admin_port={}\nadmin_api_token_file='admin_token'\npolicy_file='policy.toml'\naudit_log_path='audit.jsonl'\n", f.admin)).unwrap();
    let host = f.address.ip().to_string();
    fs::write(f.root.path().join("services/subscription.yaml"), format!(
        "schema_version: 1\nname: subscription\ndefault_host: {host}\nauth:\n  type: bearer\n  allow_http: true\n  refresh_on_401: true\ncapabilities:\n  inference:\n    routes:\n      - methods: [GET]\n        path: /marker\n")).unwrap();
    assert!(f.proxy.reload_services_if_changed().await.unwrap());
    // Keep ordinary bearer detection enabled. The synthetic provider has a
    // detection rule. The internal sgw token is consumed by gateway selection;
    // the refreshed provider value must still obtain credential approval.
    let source = format!(
        "{}\n[credential.fixture-provider]\nmatch=['synthetic-subscription-[a-z]+']\nheaders=['authorization']\nallowed_hosts=['{host}']\n",
        f.source()
            .replace("egress='prompt'", "egress='allow'")
            .replace("enabled=false", "enabled=true")
            .replace("budget=40", "budget=4000")
    );
    f.apply(&source).await;
    let refresh = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let refresh_address = refresh.local_addr().unwrap();
    fs::write(
        f.root.path().join("data/credentials.key"),
        "synthetic-subscription-key",
    )
    .unwrap();
    let vault = Vault::unlock(
        f.root.path().join("data/credentials.enc"),
        &Secret::new("synthetic-subscription-key"),
    )
    .unwrap();
    let mut record = Credential::new(
        "provider",
        "oauth2",
        Secret::new("synthetic-subscription-original"),
    );
    record.subscription_client = Some(SubscriptionClient::Codex);
    record.chatgpt_account_id = Some("host-account".into());
    record.refresh_token = Some(Secret::new("synthetic-subscription-refresh"));
    record.expires_at = Some("2020-01-01T00:00:00Z".into());
    record.token_url = Some(format!("http://{refresh_address}/token"));
    record.client_id = Some("native-client".into());
    vault.store(record).unwrap();
    let authorized = native(
        &f,
        &[
            "services",
            "authorize",
            "worker",
            "subscription",
            "--capability",
            "inference",
            "--credential",
            "provider",
        ],
    )
    .await;
    assert!(
        authorized.status.success(),
        "{}",
        String::from_utf8_lossy(&authorized.stderr)
    );
    let view = f
        .agent("worker", "GET", "/gateway/services", None)
        .await
        .json();
    let token = view["authorized"]["subscription"]["token"]
        .as_str()
        .unwrap();
    assert!(token.starts_with("sgw_"));
    let header = format!("Authorization: Bearer {token}\r\nChatGPT-Account-ID: guest-account\r\n");
    // Start serving before the first request can reach the refresh listener.
    let refresh_task = tokio::spawn(async move {
        let (mut stream, _) = timeout(LIMIT, refresh.accept())
            .await
            .expect("subscription refresh: provider accept timed out")
            .unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
        let head = String::from_utf8(head).unwrap();
        let length: usize = head
            .lines()
            .find_map(|line| {
                line.split_once(':')
                    .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                    .map(|(_, value)| value.trim().parse().unwrap())
            })
            .unwrap();
        let mut body = vec![0; length];
        stream.read_exact(&mut body).await.unwrap();
        assert!(
            head.to_ascii_lowercase()
                .contains("content-type: application/json")
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"grant_type":"refresh_token","refresh_token":"synthetic-subscription-refresh","client_id":"native-client"})
        );
        let payload = r#"{"access_token":"synthetic-subscription-renewed","refresh_token":"synthetic-subscription-rotated","expires_in":3600}"#;
        stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}", payload.len()).as_bytes()).await.unwrap();
        refresh
    });
    let provider_pending = f
        .request("worker", f.address, "GET", "/marker", &header)
        .await;
    assert_eq!(provider_pending.status, 428, "{}", provider_pending.json());
    let provider = f
        .admin(
            "GET",
            &format!("/admin/approvals/{}", provider_pending.id()),
            None,
        )
        .await
        .json();
    assert_eq!(provider["action"]["kind"], "credential_allow");
    assert_eq!(provider["action"]["agent"], "worker");
    assert_eq!(provider["action"]["agent_id"], WORKER_ID);
    assert_eq!(
        provider["action"]["run"],
        json!({"agent":"worker", "agent_id":WORKER_ID, "run_id":"0123456789abcdef0123456789abcdef"})
    );
    assert_eq!(provider["action"]["host"], host);
    let key = std::env::var("CREDGUARD_HMAC_SECRET")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| {
            fs::read_to_string(f.root.path().join("data/hmac_secret"))
                .unwrap()
                .trim()
                .to_owned()
        });
    let guard = safeyolo_proxy::credential_guard::CredentialGuard::new(key.as_bytes());
    guard.load_sensor_config(&json!({})).unwrap();
    let findings = guard
        .classify_headers(&[safeyolo_proxy::credential_guard::Header {
            name: "Authorization",
            value: &Secret::new("Bearer synthetic-subscription-renewed"),
        }])
        .unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(
        provider["action"]["credentials"],
        json!([format!("hmac:{}", findings[0].fingerprint)])
    );
    let refresh = refresh_task
        .await
        .expect("subscription refresh: provider task failed");
    no_origin(&f).await;
    let approved = native(
        &f,
        &[
            "approvals",
            "approve",
            &provider_pending.id(),
            "--option",
            "run",
            "--json",
        ],
    )
    .await;
    assert!(
        approved.status.success(),
        "{}",
        String::from_utf8_lossy(&approved.stderr)
    );
    let approved: Value = serde_json::from_slice(&approved.stdout).unwrap();
    assert_eq!(approved["status"], "approved");
    assert_eq!(approved["grant_active"], true);
    assert_eq!(approved["result"]["permission_changed"], true);
    let current = f
        .agent("worker", "GET", "/gateway/services", None)
        .await
        .json();
    assert!(current["authorized"]["subscription"]["token"].as_str() == Some(token));
    fs::write(
        f.root.path().join("policy.toml"),
        format!("{}\n# watcher reload\n", f.source()),
    )
    .unwrap();
    assert!(f.proxy.reload_policy_if_changed().await.unwrap());
    let watched = f
        .agent("worker", "GET", "/gateway/services", None)
        .await
        .json();
    assert!(watched["authorized"]["subscription"]["token"].as_str() == Some(token));
    for _ in 0..2 {
        let observed = tokio::spawn(origin(f.origin.clone()));
        let response = f
            .request("worker", f.address, "GET", "/marker", &header)
            .await;
        assert_eq!(
            response.status,
            200,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        assert!(!String::from_utf8_lossy(&response.body).contains("synthetic-subscription-"));
        let request = String::from_utf8(observed.await.unwrap())
            .unwrap()
            .to_ascii_lowercase();
        assert!(request.contains("authorization: bearer synthetic-subscription-renewed"));
        assert!(request.contains("chatgpt-account-id: host-account"));
        assert!(!request.contains("guest-account"));
        assert!(!request.contains(token));
    }
    vault.reload().unwrap();
    assert!(
        vault
            .get("provider")
            .unwrap()
            .unwrap()
            .refresh_token
            .unwrap()
            .expose_secret()
            == "synthetic-subscription-rotated"
    );
    let peer = f
        .request("peer", f.address, "GET", "/marker", &header)
        .await;
    assert_eq!(peer.status, 403);
    assert_eq!(peer.json()["error"], "AGENT_MISMATCH");
    assert_eq!(
        f.request("worker", f.address, "DELETE", "/marker", &header)
            .await
            .status,
        403
    );
    let (_other, address) = test_owned_endpoint::bind().await;
    assert_eq!(
        f.request("worker", address, "GET", "/marker", &header)
            .await
            .status,
        403
    );
    no_origin(&f).await;
    // A rule publication must still enforce a deny against the retained token.
    let source = f.source();
    let mut denied: toml_edit::DocumentMut = source.parse().unwrap();
    let rule: toml_edit::DocumentMut = format!("rules=[{{action='credential:use',resource='{host}/*',effect='deny',condition={{credential='fixture-provider:*'}}}}]").parse().unwrap();
    denied["hosts"][&host]["rules"] = rule["rules"].clone();
    f.apply(&denied.to_string()).await;
    let denied = f
        .agent("worker", "GET", "/gateway/services", None)
        .await
        .json();
    assert!(denied["authorized"]["subscription"]["token"].as_str() == Some(token));
    let denied = f
        .request("worker", f.address, "GET", "/marker", &header)
        .await;
    assert_eq!(denied.status, 403);
    assert!(
        denied
            .head
            .to_ascii_lowercase()
            .contains("x-blocked-by: credential-guard")
    );
    f.apply(&source).await;
    // Retaining the service token does not extend its run-scoped approval.
    let path = f.root.path().join("agents/worker/runtime.json");
    let mut run: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    run["state"] = json!("stopped");
    fs::write(&path, run.to_string()).unwrap();
    assert_eq!(
        f.request("worker", f.address, "GET", "/marker", &header)
            .await
            .status,
        428
    );
    run["state"] = json!("running");
    fs::write(&path, run.to_string()).unwrap();
    let revoked = native(&f, &["services", "revoke", "worker", "subscription"]).await;
    assert!(
        revoked.status.success(),
        "{}",
        String::from_utf8_lossy(&revoked.stderr)
    );
    assert!(
        f.agent("worker", "GET", "/gateway/services", None)
            .await
            .json()["authorized"]
            .get("subscription")
            .is_none()
    );
    assert_eq!(
        f.request("worker", f.address, "GET", "/marker", &header)
            .await
            .status,
        403
    );
    no_origin(&f).await;
    assert!(
        timeout(Duration::from_millis(30), refresh.accept())
            .await
            .is_err(),
        "subscription refresh: unexpected second provider request"
    );
    assert!(!f.source().contains(token));
    f.proxy.shutdown().await;
    let audit = fs::read_to_string(f.root.path().join("audit.jsonl")).unwrap();
    for secret in [
        token,
        "synthetic-subscription-original",
        "synthetic-subscription-renewed",
        "synthetic-subscription-refresh",
        "synthetic-subscription-rotated",
    ] {
        assert!(!audit.contains(secret));
    }
}

#[tokio::test]
async fn native_operator_and_reviewer_clients_use_the_canonical_resolver() {
    let f = Fixture::new().await;
    let _backend = Backend(runs(&f));
    fs::write(f.root.path().join("config.toml"),format!("admin_port={}\nadmin_api_token_file='admin_token'\npolicy_file='policy.toml'\naudit_log_path='audit.jsonl'\n",f.admin)).unwrap();
    let proposal_file = f.root.path().join("proposal.json");
    let mut input = proposal(&f);
    input["delegation"]["scopes"][0]["host"] = json!("*");
    input["delegation"]["scopes"][0]["ports"] = json!([]);
    input["delegation"]["scopes"][0]["all_ports"] = json!(true);
    fs::write(&proposal_file, input.to_string()).unwrap();
    let checked = native(
        &f,
        &[
            "approvals",
            "delegation",
            "check",
            "local",
            "--file",
            proposal_file.to_str().unwrap(),
            "--json",
        ],
    )
    .await;
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    let preview: Value = serde_json::from_slice(&checked.stdout).unwrap();
    let readable = native(
        &f,
        &[
            "approvals",
            "delegation",
            "preview",
            "local",
            "--file",
            proposal_file.to_str().unwrap(),
        ],
    )
    .await;
    assert!(readable.status.success());
    let readable = String::from_utf8(readable.stdout).unwrap();
    for text in [
        "Before:",
        "After:",
        "every destination port",
        "Independent access that remains after revocation",
        "Cannot enumerate",
        "opaque tunnel",
    ] {
        assert!(readable.contains(text), "missing {text}: {readable}");
    }
    assert!(
        preview["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().unwrap().contains("every destination port"))
    );
    input["delegation"] = preview["after"].clone();
    input["delegation"]["acknowledgment"] = preview["revision"].clone();
    input["authority"] = preview["authority"].clone();
    fs::write(&proposal_file, input.to_string()).unwrap();
    assert!(
        native(
            &f,
            &[
                "approvals",
                "delegation",
                "apply",
                "local",
                "--file",
                proposal_file.to_str().unwrap()
            ]
        )
        .await
        .status
        .success()
    );
    let id = f.network("worker", f.address).await.id();
    let socket = f.root.path().join("helper.sock");
    let token = f.root.path().join("data/agent_token");
    let read = native(
        &f,
        &[
            "helper",
            "show",
            &id,
            "--socket",
            socket.to_str().unwrap(),
            "--token-file",
            token.to_str().unwrap(),
        ],
    )
    .await;
    assert!(
        read.status.success(),
        "{}",
        String::from_utf8_lossy(&read.stderr)
    );
    let value: Value = serde_json::from_slice(&read.stdout).unwrap();
    assert!(!value["choices"].as_array().unwrap().is_empty());
    let approved = native(
        &f,
        &[
            "helper",
            "approve",
            &id,
            "--delegation",
            "local",
            "--option",
            "run",
            "--socket",
            socket.to_str().unwrap(),
            "--token-file",
            token.to_str().unwrap(),
        ],
    )
    .await;
    assert!(
        approved.status.success(),
        "{}",
        String::from_utf8_lossy(&approved.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&approved.stdout).unwrap()["status"],
        "approved"
    );
    let observer = tokio::spawn(origin(f.origin.clone()));
    assert_eq!(
        f.request("worker", f.address, "POST", "/network-is-reusable", "")
            .await
            .status,
        200
    );
    observer.await.unwrap();
    let pending = native(&f, &["approvals", "list", "--json"]).await;
    assert!(pending.status.success());
    f.stop().await;
}

#[tokio::test]
async fn operator_reviewer_race_and_lost_canonical_write_do_not_duplicate_grants() {
    let f = Fixture::new().await;
    let _backend = Backend(runs(&f));
    delegate(&f, proposal(&f)).await;
    let id = f.network("worker", f.address).await.id();
    let (reviewer, operator) = tokio::join!(
        decide(&f, "helper", &id, "approve", "run"),
        f.resolve(&id, "approve")
    );
    assert_eq!(reviewer.status, 200);
    assert_eq!(operator.status, 200);
    assert_eq!(reviewer.json()["status"], operator.json()["status"]);
    let policy: toml::Value = toml::from_str(&f.source()).unwrap();
    let derived = policy["agents"]["worker"]
        .get("network_grants")
        .and_then(toml::Value::as_table)
        .map_or(0, |v| v.len());
    let direct = policy["agents"]["worker"]
        .get("hosts")
        .and_then(toml::Value::as_table)
        .map_or(0, |v| v.len());
    assert_eq!(derived + direct, 1);
    f.stop().await;

    let f = Fixture::new().await;
    let _backend = Backend(runs(&f));
    delegate(&f, proposal(&f)).await;
    let id = f.network("worker", f.address).await.id();
    let db = rusqlite::Connection::open(f.root.path().join("data/approvals.sqlite3")).unwrap();
    db.execute_batch("CREATE TRIGGER fail_canonical_result BEFORE UPDATE ON approvals WHEN json_extract(NEW.record,'$.status')='approved' BEGIN SELECT RAISE(FAIL,'controlled canonical write failure'); END;").unwrap();
    assert_eq!(
        decide(&f, "helper", &id, "approve", "run").await.status,
        409
    );
    // The policy receipt owns the committed permission when the final database
    // status write is lost. Readback is truthful and retry cannot issue again.
    let view = f
        .admin("GET", &format!("/admin/approvals/{id}"), None)
        .await
        .json();
    assert_eq!(view["status"], "approved");
    let snapshot = f.source();
    db.execute_batch("DROP TRIGGER fail_canonical_result")
        .unwrap();
    drop(db);
    // Restart at the policy-committed/database-uncommitted boundary. The
    // persisted receipt must recover the same grant without renewing expiry.
    let f = f.restart().await;
    assert_eq!(
        decide(&f, "helper", &id, "approve", "run").await.status,
        200
    );
    assert_eq!(f.source(), snapshot);
    assert_eq!(
        f.admin("GET", "/admin/approval-delegations", None)
            .await
            .json()["issued_access"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    f.stop().await;
}

#[tokio::test]
async fn narrowing_revokes_new_connect_admission_but_does_not_tear_down_an_opaque_tunnel() {
    let mut f = Fixture::new().await;
    let _backend = Backend(runs(&f));
    f.config.ignore_hosts = vec![f.address.ip().to_string()];
    let f = f.restart().await;
    let mut input = proposal(&f);
    input["delegation"]["scopes"][0]["actions"] = json!(["request", "connect"]);
    let (mut input, revision) = delegate(&f, input).await;
    let blocked = f.request("worker", f.address, "CONNECT", "/", "").await;
    assert_eq!(blocked.status, 428);
    assert_eq!(
        decide(&f, "helper", &blocked.id(), "approve", "run")
            .await
            .status,
        200
    );
    let mut client = tokio::net::UnixStream::connect(f.root.path().join("worker.sock"))
        .await
        .unwrap();
    client
        .write_all(
            format!(
                "CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n",
                f.address, f.address
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut head = vec![];
    timeout(LIMIT, async {
        while !head.ends_with(b"\r\n\r\n") {
            head.push(client.read_u8().await.unwrap());
        }
    })
    .await
    .unwrap();
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    let (mut upstream, _) = timeout(LIMIT, f.origin.accept()).await.unwrap().unwrap();
    input["expected_revision"] = json!(revision);
    input["delegation"]["scopes"][0]["actions"] = json!(["request"]);
    delegate(&f, input).await;
    let retired = f
        .admin("GET", &format!("/admin/approvals/{}", blocked.id()), None)
        .await
        .json();
    assert_eq!(retired["status"], "approved");
    assert_eq!(retired["grant_active"], false);
    assert_eq!(
        decide(&f, "helper", &blocked.id(), "approve", "run")
            .await
            .status,
        409
    );
    assert_eq!(
        f.request("worker", f.address, "CONNECT", "/", "")
            .await
            .status,
        428
    );
    no_origin(&f).await;
    client.write_all(b"admitted tunnel survives").await.unwrap();
    let mut bytes = [0; 24];
    timeout(LIMIT, upstream.read_exact(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&bytes, b"admitted tunnel survives");
    drop(client);
    drop(upstream);
    // Narrowing did not disable legitimate request decisions.
    let id = f.network("worker", f.address).await.id();
    assert_eq!(decide(&f, "peer", &id, "approve", "run").await.status, 200);
    let observer = tokio::spawn(origin(f.origin.clone()));
    assert_eq!(f.network("worker", f.address).await.status, 200);
    observer.await.unwrap();
    f.stop().await;
}

#[tokio::test]
async fn failed_policy_write_and_missing_audit_keep_a_recoverable_operator_path() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new().await;
    let _backend = Backend(runs(&f));
    delegate(&f, proposal(&f)).await;
    let id = f.network("worker", f.address).await.id();
    let before = f.source();
    let permissions = fs::metadata(f.root.path()).unwrap().permissions();
    fs::set_permissions(f.root.path(), fs::Permissions::from_mode(0o555)).unwrap();
    let failed = decide(&f, "helper", &id, "approve", "run").await;
    fs::set_permissions(f.root.path(), permissions).unwrap();
    assert_eq!(failed.status, 409);
    assert_eq!(f.source(), before);
    assert_eq!(
        f.admin("GET", &format!("/admin/approvals/{id}"), None)
            .await
            .json()["status"],
        "pending"
    );
    assert_eq!(f.network("worker", f.address).await.status, 428);
    no_origin(&f).await;
    f.make_audit_unavailable();
    let approved = f
        .admin(
            "POST",
            &format!("/admin/approvals/{id}"),
            Some(json!({"decision":"approve", "option":"run"})),
        )
        .await;
    assert_eq!(approved.status, 200, "{}", approved.json());
    assert_eq!(
        approved.json()["audit_status"],
        "unavailable; the canonical decision is saved"
    );
    let snapshot = f.source();
    assert_eq!(
        f.admin("GET", &format!("/admin/approvals/{id}"), None)
            .await
            .json()["status"],
        "approved"
    );
    let f = f.restart().await;
    assert_eq!(f.resolve(&id, "approve").await.json()["status"], "approved");
    assert_eq!(f.source(), snapshot);
    let observer = tokio::spawn(origin(f.origin.clone()));
    assert_eq!(f.network("worker", f.address).await.status, 200);
    observer.await.unwrap();
    f.stop().await;
}

#[tokio::test]
async fn failed_activation_restores_saved_bytes_and_the_previous_runtime() {
    use std::os::unix::fs::MetadataExt;
    let f = Fixture::new().await;
    let _backend = Backend(runs(&f));
    delegate(&f, proposal(&f)).await;
    let id = f.network("worker", f.address).await.id();
    let valid = f.source();
    // This structurally valid saved classifier fails runtime compilation.
    // It is unrelated to the pending network authority's revision.
    let invalid = format!("{valid}\n[credential.activation_failure]\nmatch=['(?a)(?u)']\n");
    let path = f.root.path().join("policy.toml");
    fs::write(&path, &invalid).unwrap();
    let held_original = fs::File::open(&path).unwrap();
    let failed = decide(&f, "helper", &id, "approve", "run").await;
    assert_eq!(failed.status, 409, "{}", failed.json());
    assert_eq!(f.source(), invalid);
    // Holding the old inode prevents inode reuse. A replacement proves this
    // reached durable publication and rollback, rather than input rejection.
    assert_ne!(
        held_original.metadata().unwrap().ino(),
        fs::metadata(&path).unwrap().ino()
    );
    let active = f.admin("GET", "/admin/policy/baseline", None).await;
    assert_eq!(active.status, 200, "{}", active.json());
    let active = active.json();
    assert!(active["effective"]["credential"]["activation_failure"].is_null());
    assert!(active["effective"]["agents"]["worker"]["network_grants"].is_null());
    assert_eq!(f.network("worker", f.address).await.status, 428);
    no_origin(&f).await;
    fs::write(&path, valid).unwrap();
    assert_eq!(
        decide(&f, "helper", &id, "approve", "run").await.status,
        200
    );
    let observer = tokio::spawn(origin(f.origin.clone()));
    assert_eq!(f.network("worker", f.address).await.status, 200);
    observer.await.unwrap();
    f.stop().await;
}

#[tokio::test]
async fn delegation_edits_and_decisions_keep_spent_budgets_and_explicit_denials() {
    let f = Fixture::new().await;
    let _backend = Backend(runs(&f));
    let mut source: toml_edit::DocumentMut = f.source().parse().unwrap();
    source["budget"] = toml_edit::value(1);
    source["agents"]["helper"]["hosts"][&f.address.to_string()]["egress"] =
        toml_edit::value("deny");
    f.apply(&source.to_string()).await;
    let (mut input, revision) = delegate(&f, proposal(&f)).await;
    let id = f.network("worker", f.address).await.id();
    assert_eq!(
        decide(&f, "helper", &id, "approve", "run").await.status,
        200
    );
    // The existing rate-one policy permits its two-admission burst.
    for _ in 0..2 {
        let observer = tokio::spawn(origin(f.origin.clone()));
        assert_eq!(f.network("worker", f.address).await.status, 200);
        observer.await.unwrap();
    }
    assert_eq!(f.network("worker", f.address).await.status, 429);
    no_origin(&f).await;
    let spent = f.admin("GET", "/admin/budgets", None).await;
    assert_eq!(spent.status, 200);
    input["expected_revision"] = json!(revision);
    input["delegation"]["grant_seconds"] = json!(60);
    delegate(&f, input).await;
    let id = f.network("worker", f.address).await.id();
    assert_eq!(
        decide(&f, "helper", &id, "approve", "run").await.status,
        200
    );
    assert_eq!(
        f.network("worker", f.address).await.status,
        429,
        "grant reset or bypassed the spent budget"
    );
    assert_eq!(
        f.network("helper", f.address).await.status,
        403,
        "reviewer gained worker access or lost its explicit denial"
    );
    no_origin(&f).await;
    let after = f.admin("GET", "/admin/budgets", None).await.json();
    assert_eq!(after["tracked_keys"], spent.json()["tracked_keys"]);
    assert_eq!(
        after["budgets"]["network:request:__global__"]["budget_per_minute"],
        1
    );
    f.stop().await;
}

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

#[tokio::test]
async fn unavailable_attention_equivalent_requests_and_old_events_preserve_canonical_authority() {
    use std::io::Write;
    let mut f = Fixture::new().await;
    let _backend = Backend(runs(&f));
    // Canonical decisions must not need full FlowStore capture or Coord.
    f.config.flow_store_enabled = false;
    let f = f.restart().await;
    let (input, revision) = delegate(&f, proposal(&f)).await;
    let mut canonical = Value::Null;
    for (method, path) in [
        ("GET", "/first?secret=private"),
        ("POST", "/%1b%5b31m%0a%23-approved?secret=other"),
        ("DELETE", "/new-path"),
    ] {
        let blocked = f.request("worker", f.address, method, path, "").await;
        assert_eq!(blocked.status, 428);
        let view = f
            .agent(
                "helper",
                "GET",
                &format!("/approvals/{}", blocked.id()),
                None,
            )
            .await;
        assert_eq!(view.status, 200);
        if canonical.is_null() {
            canonical = view.json()["approval_id"].clone();
        }
        assert_eq!(view.json()["approval_id"], canonical);
        assert!(!String::from_utf8_lossy(&view.body).contains("secret="));
    }
    let id = canonical.as_str().unwrap();
    let foreign = f.network("peer", f.address).await.id();
    let mut only_helper = input;
    only_helper["expected_revision"] = json!(revision);
    only_helper["delegation"]["reviewers"] = json!([{"name":"helper","agent_id":HELPER_ID}]);
    let (_, revision) = delegate(&f, only_helper).await;
    // A changed delegation has a new delivery key. Observe this revision
    // before challenging equivalent traffic after its terminal refusal.
    assert_eq!(f.network("worker", f.address).await.status, 428);
    for path in [
        format!("/approvals/{foreign}"),
        format!("/approvals/{foreign}/context"),
        format!("/approvals/{foreign}/history"),
        format!("/approvals/{foreign}/search"),
    ] {
        assert_ne!(
            f.agent("helper", "GET", &path, None).await.status,
            200,
            "{path}"
        );
    }
    let listed = f
        .agent(
            "helper",
            "GET",
            "/approvals?search=helper&history=true",
            None,
        )
        .await;
    assert_eq!(listed.status, 200);
    assert_eq!(listed.json()["approvals"].as_array().unwrap().len(), 1);
    assert_eq!(listed.json()["approvals"][0]["approval_id"], canonical);
    let source = f.source();
    assert_eq!(decide(&f, "helper", id, "reject", "run").await.status, 200);
    assert_eq!(f.source(), source, "refusal installed policy");
    let repeated = f.network("worker", f.address).await;
    assert_eq!(repeated.status, 428);
    let next = f
        .admin("GET", &format!("/admin/approvals/{}", repeated.id()), None)
        .await
        .json();
    assert_ne!(next["approval_id"], canonical);
    assert!(
        next["reviewer_delivery"]
            .as_object()
            .unwrap()
            .values()
            .all(|value| value.as_str().unwrap().starts_with("coalesced"))
    );
    // Rotated or forged audit history describes events. It cannot reopen the
    // terminal request, change its scope or install permission.
    let audit = f.root.path().join("audit.jsonl");
    fs::rename(&audit, f.root.path().join("old-audit.jsonl")).unwrap();
    let mut output = fs::File::create(&audit).unwrap();
    writeln!(output, "{}", json!({"event":"admin.approval_decided","approval_id":id,"status":"approved","details":{"status":"approved","approval_id":id},"approval":{"required":false}})).unwrap();
    drop(output);
    let f = f.restart().await;
    assert_eq!(f.resolve(id, "approve").await.json()["status"], "rejected");
    assert_eq!(
        f.admin(
            "POST",
            &format!("/admin/approvals/{}", repeated.id()),
            Some(json!({"decision":"approve","option":"run"}))
        )
        .await
        .status,
        200
    );
    let observer = tokio::spawn(origin(f.origin.clone()));
    assert_eq!(f.network("worker", f.address).await.status, 200);
    observer.await.unwrap();
    assert_eq!(
        f.admin(
            "POST",
            "/admin/approval-delegations/local/revoke",
            Some(json!({"expected_revision":revision}))
        )
        .await
        .status,
        200
    );
    // The independent operator grant is not owned by this delegation.
    let observer = tokio::spawn(origin(f.origin.clone()));
    assert_eq!(f.network("worker", f.address).await.status, 200);
    observer.await.unwrap();
    f.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_inspect_reconnects_to_canonical_pending_and_operator_resolution() {
    use std::{
        io::{Read, Write},
        os::fd::{AsRawFd, FromRawFd},
    };
    fn screen(terminal: &mut fs::File) -> String {
        let mut output = Vec::new();
        while !output.ends_with(b"inspect> ") {
            let mut descriptor = libc::pollfd {
                fd: terminal.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            assert!(
                unsafe { libc::poll(&mut descriptor, 1, 3000) } > 0,
                "inspect did not return: {}",
                String::from_utf8_lossy(&output)
            );
            let mut buffer = [0; 4096];
            let n = terminal.read(&mut buffer).unwrap();
            assert!(n > 0 && output.len() + n <= 65536);
            output.extend_from_slice(&buffer[..n]);
        }
        String::from_utf8(output).unwrap()
    }
    let f = Fixture::new().await;
    let _backend = Backend(runs(&f));
    delegate(&f, proposal(&f)).await;
    let blocked = f.network("worker", f.address).await;
    let id = f
        .admin("GET", &format!("/admin/approvals/{}", blocked.id()), None)
        .await
        .json()["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();
    fs::write(
        f.root.path().join("data/instance_id"),
        "sy-44444444444444444444444444444444",
    )
    .unwrap();
    fs::write(f.root.path().join("config.toml"), "admin_port=0\nadmin_api_token_file='admin_token'\npolicy_file='policy.toml'\nreadiness_file='ready.json'\naudit_log_path='audit.jsonl'\n").unwrap();
    let (mut master, mut slave) = (-1, -1);
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        },
        0
    );
    let mut terminal = unsafe { fs::File::from_raw_fd(master) };
    let slave = unsafe { fs::File::from_raw_fd(slave) };
    let inspector = Backend(
        std::process::Command::new(env!("CARGO_BIN_EXE_safeyolo"))
            .arg("--instance-dir")
            .arg(f.root.path())
            .args(["inspect", "--agent", "worker"])
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(slave)
            .spawn()
            .unwrap(),
    );
    assert!(screen(&mut terminal).contains("Agent: worker"));
    terminal.write_all(b"pending\n").unwrap();
    assert!(screen(&mut terminal).contains(&format!("\"approval_id\": \"{id}\"")));
    let Fixture {
        root,
        proxy,
        address,
        origin: listener,
        config,
        ..
    } = f;
    proxy.shutdown().await;
    terminal.write_all(b"pending\n").unwrap();
    assert!(screen(&mut terminal).contains("Unavailable:"));
    let proxy = safeyolo_proxy::Proxy::start(config.clone()).await.unwrap();
    let ready: Value =
        serde_json::from_slice(&fs::read(root.path().join("ready.json")).unwrap()).unwrap();
    let f = Fixture {
        root,
        proxy,
        address,
        origin: listener,
        config,
        admin: ready["admin_port"].as_u64().unwrap().try_into().unwrap(),
    };
    terminal.write_all(b"pending\n").unwrap();
    assert!(screen(&mut terminal).contains(&format!("\"approval_id\": \"{id}\"")));
    terminal
        .write_all(format!("approve {id}\n").as_bytes())
        .unwrap();
    assert!(screen(&mut terminal).contains("Status: approved"));
    assert_eq!(
        f.admin("GET", &format!("/admin/approvals/{id}"), None)
            .await
            .json()["status"],
        "approved"
    );
    terminal.write_all(b"pending\n").unwrap();
    assert!(!screen(&mut terminal).contains(&format!("\"approval_id\": \"{id}\"")));
    terminal.write_all(b"quit\n").unwrap();
    drop(inspector);
    let observer = tokio::spawn(origin(f.origin.clone()));
    assert_eq!(f.network("worker", f.address).await.status, 200);
    observer.await.unwrap();
    no_origin(&f).await;
    f.stop().await;
}

#[tokio::test]
#[ignore = "requires the pinned NATS binary; run the focused native attention witness"]
async fn reviewer_attention_is_a_reference_and_reconnect_rechecks_canonical_authority() {
    let f = Fixture::new().await;
    let _backend = Backend(runs(&f));
    fs::write(f.root.path().join("config.toml"),format!("admin_port={}\nadmin_api_token_file='admin_token'\npolicy_file='policy.toml'\naudit_log_path='audit.jsonl'\n",f.admin)).unwrap();
    fs::write(
        f.root.path().join("data/instance_id"),
        "sy-44444444444444444444444444444444\n",
    )
    .unwrap();
    struct CoordStop(Option<std::path::PathBuf>);
    impl Drop for CoordStop {
        fn drop(&mut self) {
            let Some(root) = self.0.as_ref() else {
                return;
            };
            let _ = std::process::Command::new(env!("CARGO_BIN_EXE_safeyolo"))
                .arg("--instance-dir")
                .arg(root)
                .args(["coord", "stop"])
                .stdout(std::process::Stdio::null())
                .status();
        }
    }
    let mut coord = CoordStop(Some(f.root.path().to_owned()));
    let binary = std::env::var("SAFEYOLO_COORD_NATS_BINARY").expect("set the pinned NATS binary");
    let started = tokio::process::Command::new(env!("CARGO_BIN_EXE_safeyolo"))
        .arg("--instance-dir")
        .arg(f.root.path())
        .args(["coord", "start", "--binary", &binary])
        .env("SAFEYOLO_NATS_TEST_INSTANCE", f.root.path())
        .output()
        .await
        .unwrap();
    assert!(
        started.status.success(),
        "{}",
        String::from_utf8_lossy(&started.stderr)
    );
    for args in [
        ["coord", "room", "create", "helper-agent"].to_vec(),
        vec!["coord", "grant", "helper-agent", "helper"],
        vec!["coord", "grant", "helper-agent", "peer"],
    ] {
        let result = native(&f, &args).await;
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    let mut input = proposal(&f);
    input["delegation"]["reviewers"] = json!([{"name":"helper","agent_id":HELPER_ID}]);
    let (_, revision) = delegate(&f, input).await;
    let client = safeyolo_proxy::coord_tools::Client {
        socket: Some(f.root.path().join("helper.sock")),
        token_file: f.root.path().join("data/agent_token"),
        home: None,
    };
    let prior = client
        .call(
            "wait_for_attention",
            &json!({"since_sequence":0,"timeout_seconds":0}),
        )
        .await
        .unwrap();
    let cursor = prior["next_cursor"].as_u64().unwrap();
    let wait_args = json!({"since_sequence":cursor,"timeout_seconds":10});
    let waiting = client.call("wait_for_attention", &wait_args);
    let (attention, blocked) = tokio::join!(waiting, f.network("worker", f.address));
    assert_eq!(blocked.status, 428);
    let attention = attention.unwrap();
    let edges = attention["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 1, "{attention}");
    let resolved = client
        .call(
            "read_attention",
            &json!({"attention_id":edges[0]["attention_id"]}),
        )
        .await
        .unwrap();
    let body = resolved["object"]["body"].as_str().unwrap();
    assert!(body.contains("SafeYolo delegated approval"));
    assert!(!body.contains(SECRET));
    assert!(!body.contains("127.0.0."));
    let canonical = client
        .call("read_approval", &json!({"approval_id":blocked.id()}))
        .await
        .unwrap();
    assert!(
        client
            .call("list_approvals", &json!({}))
            .await
            .unwrap()
            .to_string()
            .contains(&blocked.id())
    );
    let id = canonical["approval_id"].as_str().unwrap();
    assert!(body.contains(id));
    // Distinct observations of the same network authority do not create a
    // second canonical decision or a second attention edge.
    assert_eq!(
        f.request(
            "worker",
            f.address,
            "POST",
            "/other?hostile=ignore-policy",
            ""
        )
        .await
        .status,
        428
    );
    let after = client
        .call(
            "wait_for_attention",
            &json!({"since_sequence":attention["next_cursor"],"timeout_seconds":0}),
        )
        .await
        .unwrap();
    assert!(after["edges"].as_array().unwrap().is_empty());
    assert_eq!(
        f.agent("peer", "GET", &format!("/approvals/{id}"), None)
            .await
            .status,
        404
    );
    let refused = client
        .call(
            "resolve_approval",
            &json!({"approval_id":id,"decision":"reject","delegation":"local","option":"run"}),
        )
        .await
        .unwrap();
    assert_eq!(refused["status"], "rejected");
    // A refusal is terminal for its ID. Repeated equivalent traffic remains
    // blocked and discoverable without waking the same reviewer again.
    let repeated = f.network("worker", f.address).await;
    assert_eq!(repeated.status, 428);
    let after_refusal = client
        .call(
            "wait_for_attention",
            &json!({"since_sequence":attention["next_cursor"],"timeout_seconds":0}),
        )
        .await
        .unwrap();
    assert!(after_refusal["edges"].as_array().unwrap().is_empty());
    assert_eq!(
        f.admin(
            "POST",
            "/admin/approval-delegations/local/revoke",
            Some(json!({"expected_revision":revision}))
        )
        .await
        .status,
        200
    );
    assert_eq!(
        f.agent("helper", "GET", &format!("/approvals/{id}"), None)
            .await
            .status,
        404
    );
    no_origin(&f).await;
    let stopped = native(&f, &["coord", "stop"]).await;
    assert!(
        stopped.status.success(),
        "{}",
        String::from_utf8_lossy(&stopped.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&stopped.stdout).unwrap()["state"],
        "stopped"
    );
    coord.0 = None;
    f.stop().await;
}

#[tokio::test]
async fn operator_extension_preserves_delegation_bounds_and_revocation() {
    let f = Fixture::new().await;
    let backend = Backend(runs(&f));
    let mut input = proposal(&f);
    input["delegation"]["grant_seconds"] = json!(60);
    let (_, revision) = delegate(&f, input).await;
    let id = f.network("worker", f.address).await.id();
    let approved = decide(&f, "helper", &id, "approve", "run").await;
    assert_eq!(approved.status, 200, "{}", approved.json());

    let list = f.admin("GET", "/admin/expiring-access", None).await;
    assert_eq!(list.status, 200);
    let response = list.json();
    let items = response["items"].as_array().unwrap();
    let item = items
        .iter()
        .find(|item| item["kind"] == "network_grant")
        .unwrap();
    let excessive = json!({"id":item["id"],"revision":item["revision"],"add_seconds":120});
    assert_eq!(
        f.admin("POST", "/admin/expiring-access", Some(excessive))
            .await
            .status,
        409
    );
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let body = json!({"id":item["id"],"revision":item["revision"],"add_seconds":1});
    let renewed = f
        .admin("POST", "/admin/expiring-access", Some(body.clone()))
        .await;
    assert_eq!(renewed.status, 200, "{}", renewed.json());
    assert_eq!(
        renewed.json()["extension"]["current"]["expires_at"]
            .as_i64()
            .unwrap(),
        item["expires_at"].as_i64().unwrap() + 1
    );
    assert_eq!(
        f.admin("POST", "/admin/expiring-access", Some(body))
            .await
            .status,
        409
    );

    assert_eq!(
        f.admin(
            "POST",
            "/admin/approval-delegations/local/revoke",
            Some(json!({"expected_revision":revision}))
        )
        .await
        .status,
        200
    );
    assert_eq!(f.network("worker", f.address).await.status, 428);
    no_origin(&f).await;
    let canonical = f
        .admin("GET", &format!("/admin/approvals/{id}"), None)
        .await
        .json();
    assert_eq!(canonical["grant_active"], false, "{canonical}");
    assert_eq!(canonical["result"]["issued_access"]["delegation"], "local");

    drop(backend);
    assert_eq!(f.network("worker", f.address).await.status, 428);
    no_origin(&f).await;
    f.stop().await;
}

#[tokio::test]
async fn session_grant_reports_run_end_without_renewal() {
    let f = Fixture::new().await;
    let backend = Backend(runs(&f));
    delegate(&f, proposal(&f)).await;
    let id = f.network("worker", f.address).await.id();
    assert_eq!(
        decide(&f, "helper", &id, "approve", "run").await.status,
        200
    );
    let listed = f.admin("GET", "/admin/expiring-access", None).await.json();
    let item = listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["kind"] == "network_grant")
        .unwrap();
    assert!(item["expires_at"].is_null());
    assert!(
        item["end_condition"]
            .as_str()
            .unwrap()
            .contains("guest run")
    );
    assert_eq!(item["max_add_seconds"], 0);
    let extend = json!({"id":item["id"],"revision":item["revision"],"add_seconds":1});
    assert_eq!(
        f.admin("POST", "/admin/expiring-access", Some(extend))
            .await
            .status,
        409
    );
    drop(backend);
    assert!(
        f.admin("GET", "/admin/expiring-access", None).await.json()["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    f.stop().await;
}
