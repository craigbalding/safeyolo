//! Saved edits are not authority until the in-process owner activates them.
use super::*;

fn canonical(f: &Fixture, id: &str) -> String {
    rusqlite::Connection::open(f.root.path().join("data/approvals.sqlite3"))
        .unwrap()
        .query_row(
            "SELECT record FROM approvals WHERE approval_id=?1",
            [id],
            |row| row.get(0),
        )
        .unwrap()
}

async fn pending(f: &Fixture) -> String {
    let blocked = f.network("worker", f.address).await;
    assert_eq!(blocked.status, 428);
    f.admin("GET", &format!("/admin/approvals/{}", blocked.id()), None)
        .await
        .json()["approval_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

async fn visible(f: &Fixture, id: &str) {
    for (agent, path) in [("helper", "/approvals"), ("operator", "/admin/approvals")] {
        let reply = if agent == "operator" {
            f.admin("GET", path, None).await
        } else {
            f.agent(agent, "GET", path, None).await
        };
        assert_eq!(reply.status, 200, "{}", reply.json());
        assert!(
            reply.json()["approvals"]
                .as_array()
                .unwrap()
                .iter()
                .any(|view| view["approval_id"] == id && view["status"] == "pending")
        );
        let path = format!("{path}/{id}");
        let reply = if agent == "operator" {
            f.admin("GET", &path, None).await
        } else {
            f.agent(agent, "GET", &path, None).await
        };
        assert_eq!(reply.status, 200, "{}", reply.json());
        assert_eq!(reply.json()["status"], "pending");
    }
}

#[tokio::test]
async fn unactivated_reviewer_edits_do_not_change_views_or_decision_eligibility() {
    for change in ["revoke", "narrow"] {
        for decision in ["defer", "reject", "approve"] {
            let f = Fixture::new().await;
            let _backend = Backend(runs(&f));
            let (_, revision) = delegate(&f, proposal(&f)).await;
            let id = pending(&f).await;
            let before = canonical(&f, &id);
            let mut document: toml_edit::DocumentMut = f.source().parse().unwrap();
            if change == "revoke" {
                document["approval_delegations"]
                    .as_table_like_mut()
                    .unwrap()
                    .remove("local");
            } else {
                let mut input = proposal(&f);
                input["expected_revision"] = json!(revision);
                input["delegation"]["reviewers"] = json!([{"name":"peer","agent_id":PEER_ID}]);
                let preview = f
                    .admin(
                        "POST",
                        "/admin/approval-delegations/local/preview",
                        Some(input),
                    )
                    .await;
                assert_eq!(preview.status, 200, "{}", preview.json());
                let mut narrowed = preview.json()["after"].clone();
                narrowed["acknowledgment"] = preview.json()["revision"].clone();
                document["approval_delegations"]["local"] = toml_edit::value(narrowed.to_string());
            }
            let saved = document.to_string();
            fs::write(f.root.path().join("policy.toml"), &saved).unwrap();
            visible(&f, &id).await;
            let result = decide(&f, "helper", &id, decision, "run").await;
            assert_eq!(result.status, 200, "{change}/{decision}: {}", result.json());
            assert_eq!(
                result.json()["status"],
                match decision {
                    "approve" => "approved",
                    "reject" => "rejected",
                    _ => "pending",
                }
            );
            if decision == "defer" {
                assert_eq!(canonical(&f, &id), before);
            }
            if decision != "approve" {
                assert_eq!(
                    f.source(),
                    saved,
                    "a non-policy decision activated a saved edit"
                );
            } else {
                // The deliberate write activates the saved removal too. The
                // decision remains history; its derived grant is now inactive.
                assert_eq!(result.json()["grant_active"], false);
            }
            no_origin(&f).await;
            f.stop().await;
        }
    }
}

#[tokio::test]
async fn failed_activation_preserves_reads_and_rejection_but_write_failure_is_separate() {
    for decision in ["defer", "reject", "approve"] {
        let f = Fixture::new().await;
        let _backend = Backend(runs(&f));
        delegate(&f, proposal(&f)).await;
        let id = pending(&f).await;
        let before = canonical(&f, &id);
        let source = f.source();
        let invalid = format!("{source}\n[invalid");
        fs::write(f.root.path().join("policy.toml"), &invalid).unwrap();
        let rejected = f
            .admin(
                "PUT",
                "/admin/policy/baseline",
                Some(json!({"source":invalid})),
            )
            .await;
        assert_eq!(rejected.status, 400, "{}", rejected.json());
        visible(&f, &id).await;
        let result = decide(&f, "helper", &id, decision, "run").await;
        if decision == "approve" {
            assert_eq!(result.status, 503, "{}", result.json());
            assert!(
                result.json()["error"]
                    .as_str()
                    .unwrap()
                    .contains("persistence")
            );
            assert_eq!(canonical(&f, &id), before);
            // Repair the document. No new delegation or reviewer approval is needed.
            fs::write(f.root.path().join("policy.toml"), source).unwrap();
            assert_eq!(
                decide(&f, "helper", &id, "approve", "run").await.status,
                200
            );
        } else {
            assert_eq!(result.status, 200, "{}", result.json());
            assert_eq!(f.source(), invalid);
            if decision == "defer" {
                assert_eq!(canonical(&f, &id), before);
            }
        }
        no_origin(&f).await;
        f.stop().await;
    }
}

#[tokio::test]
async fn activated_reviewer_removal_refuses_all_decisions_without_mutating_the_request() {
    let f = Fixture::new().await;
    let _backend = Backend(runs(&f));
    delegate(&f, proposal(&f)).await;
    let id = pending(&f).await;
    let before = canonical(&f, &id);
    let mut document: toml_edit::DocumentMut = f.source().parse().unwrap();
    document["approval_delegations"]
        .as_table_like_mut()
        .unwrap()
        .remove("local");
    f.apply(&document.to_string()).await;
    let list = f.agent("helper", "GET", "/approvals", None).await;
    assert_eq!(list.status, 200);
    assert_eq!(list.json()["approvals"], json!([]));
    assert_eq!(
        f.agent("helper", "GET", &format!("/approvals/{id}"), None)
            .await
            .status,
        404
    );
    for decision in ["approve", "reject", "defer"] {
        let result = decide(&f, "helper", &id, decision, "run").await;
        assert_eq!(result.status, 409, "{}", result.json());
        assert_eq!(canonical(&f, &id), before);
    }
    no_origin(&f).await;
    f.stop().await;
}

#[tokio::test]
async fn saved_receipt_recovers_the_decision_without_activating_or_reissuing_permission() {
    let f = Fixture::new().await;
    let _backend = Backend(runs(&f));
    delegate(&f, proposal(&f)).await;
    let id = pending(&f).await;
    let pending_record = canonical(&f, &id);
    let original = f.source();
    let approved = decide(&f, "helper", &id, "approve", "run").await;
    assert_eq!(approved.status, 200);
    let saved = f.source();
    let result = serde_json::from_str::<Value>(&canonical(&f, &id)).unwrap()["result"].clone();
    // Recreate a committed policy receipt whose DB commit and activation
    // confirmation were lost. The active generation has no grant or receipt.
    f.apply(&original).await;
    rusqlite::Connection::open(f.root.path().join("data/approvals.sqlite3"))
        .unwrap()
        .execute(
            "UPDATE approvals SET status='pending',record=?1 WHERE approval_id=?2",
            rusqlite::params![pending_record, id],
        )
        .unwrap();
    fs::write(f.root.path().join("policy.toml"), &saved).unwrap();
    visible(&f, &id).await;
    let recovered = decide(&f, "helper", &id, "approve", "run").await;
    assert_eq!(recovered.status, 503, "{}", recovered.json());
    assert_eq!(recovered.json()["status"], "activation_unconfirmed");
    assert_eq!(recovered.json()["grant_active"], false);
    let record: Value = serde_json::from_str(&canonical(&f, &id)).unwrap();
    assert_eq!(record["status"], "approved");
    assert_eq!(record["result"], result);
    assert_eq!(f.source(), saved, "recovery rewrote the committed effect");
    assert_eq!(f.network("worker", f.address).await.status, 428);
    no_origin(&f).await;
    f.stop().await;
}
