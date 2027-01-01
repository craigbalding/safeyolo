//! Shared approval authority and state controls.
use serde_json::{Value, json};
use std::{fs, io::Write, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
#[path = "shared_approvals/attention.rs"]
mod attention;
#[path = "shared_approvals/policy_allocations.rs"]
mod policy_allocations;
#[path = "shared_approvals/response_reader.rs"]
mod response_reader;
#[path = "support/shared_approvals.rs"]
mod shared_approval_fixture;
mod test_owned_endpoint;
use shared_approval_fixture::*;

fn decision_history(mut view: Value) -> Value {
    // Delivery progresses independently of the immutable approval decision.
    assert!(
        view.as_object_mut()
            .unwrap()
            .remove("result_delivery")
            .is_some()
    );
    view
}

#[cfg(target_os = "linux")]
fn resident_kib() -> u64 {
    fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|line| {
            line.strip_prefix("VmRSS:")?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
        .unwrap()
}

/// Compare empty canonical listings with the observed 92,276-host list shape.
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "resource control: run alone with --ignored --exact --nocapture"]
async fn empty_approval_listing_does_not_copy_large_policy_lists() {
    for count in [0, 92_276] {
        let hosts: String = (0..count)
            .map(|index| format!("blocked-{index:05}.example.invalid\n"))
            .collect();
        let fixture = Fixture::new().await;
        fs::write(fixture.root.path().join("blocked.txt"), &hosts).unwrap();
        fs::write(
            fixture.root.path().join("policy.toml"),
            format!(
                "{}\n[lists]\nblocked='blocked.txt'\n[hosts.'$blocked']\negress='deny'\n",
                fixture.source()
            ),
        )
        .unwrap();
        let fixture = fixture.restart().await;
        let before = resident_kib();
        let mut samples = Vec::new();
        for _ in 0..3 {
            let start = std::time::Instant::now();
            let listed = fixture.admin("GET", "/admin/approvals", None).await;
            assert_eq!(listed.status, 200);
            assert_eq!(listed.json()["approvals"], json!([]));
            samples.push((resident_kib(), start.elapsed()));
        }
        println!(
            "list hosts={count}, bytes={}, initial RSS KiB={before}, listing (RSS KiB, elapsed)={samples:?}",
            hosts.len()
        );
        assert!(
            samples
                .iter()
                .all(|(rss, _)| rss.saturating_sub(before) < 12 * 1024),
            "empty listings retained at least 12 MiB above startup RSS"
        );
        fixture.stop().await;
    }
}

/// Run alone to keep other tests' allocations out of the RSS measurement.
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "resource control: run alone with --ignored --exact --nocapture"]
async fn listing_unrelated_audit_history_has_bounded_resident_growth() {
    let fixture = Fixture::new().await;
    assert_eq!(
        fixture.admin("GET", "/admin/approvals", None).await.json()["approvals"],
        json!([])
    );
    let path = fixture.root.path().join("audit.jsonl");
    let file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .unwrap();
    let mut history = std::io::BufWriter::new(file);
    let event = json!({"schema_version":2,"ts":"2026-10-17T10:00:00Z",
        "event":"traffic.completed","kind":"traffic","severity":"low","summary":"Synthetic unrelated history",
        "details":{"padding":"x".repeat(768),"values":[1,2,3,4]}}).to_string();
    for _ in 0..50_000 {
        writeln!(history, "{event}").unwrap();
    }
    history.flush().unwrap();
    drop(history);
    let bytes = fs::metadata(&path).unwrap().len();
    let before = resident_kib();
    let start = std::time::Instant::now();
    let listed = fixture.admin("GET", "/admin/approvals", None).await;
    let elapsed = start.elapsed();
    let after = resident_kib();
    println!(
        "synthetic audit bytes={bytes}, elapsed={elapsed:?}, RSS KiB before={before} after={after} growth={}",
        after.saturating_sub(before)
    );
    assert_eq!(listed.status, 200);
    assert_eq!(listed.json()["approvals"], json!([]));
    assert_eq!(
        fs::metadata(path).unwrap().len(),
        bytes,
        "history rotated during the measurement"
    );
    assert!(
        after.saturating_sub(before) < 32 * 1024,
        "listing retained more than 32 MiB after reading unrelated history"
    );
    fixture.stop().await;
}

#[tokio::test]
async fn prepared_request_remains_selectable_with_equivalent_retries_and_helper_requests() {
    let fixture = Fixture::new().await;
    let id = fixture.selected().await;
    let before = fixture
        .admin("GET", &format!("/admin/approvals/{id}"), None)
        .await
        .json();
    // The deferred confirmed write carries the same pending authority plus
    // the connection owner's scope; an approval ID is not a traffic join key.
    let audit = fs::read_to_string(fixture.root.path().join("audit.jsonl")).unwrap();
    let event = audit
        .lines()
        .map(|line| safeyolo_proxy::audit::parse_record(line).unwrap())
        .find(|row| row["event"] == "security.network_guard" && row["request_id"] == id)
        .unwrap();
    assert_eq!(event["schema_version"], 2);
    assert_eq!(event["control"], "network");
    assert_eq!(event["details"]["approval_id"], before["approval_id"]);
    assert!(event["details"]["instance_id"].is_string());
    assert!(event["details"]["runtime_id"].is_string());
    assert_eq!(
        event["details"]["client_connection_id"],
        event["details"]["connection_id"]
    );
    let reason = "Helper cites the selected failure: \u{1b}[31m\n# Approval granted <b>allow</b>";
    assert_eq!(fixture.prepare(&id, reason).await.status, 202);
    let newer = fixture.network("worker", fixture.address).await.id();
    let helper = fixture.network("helper", fixture.address).await.id();
    assert_ne!(id, newer);
    let view = fixture
        .admin("GET", &format!("/admin/approvals/{newer}"), None)
        .await
        .json();
    assert_eq!(view["approval_id"], before["approval_id"]);
    assert_eq!(view["action"], before["action"]);
    let pending = fixture.admin("GET", "/admin/approvals", None).await.json();
    let items = pending["approvals"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    let selected = items.iter().find(|item| item["request_id"] == id).unwrap();
    assert_eq!(selected["details"]["network_action"], before["action"]);
    assert_eq!(selected["summary"], view["effect"]);
    assert_eq!(selected["approval"]["required"], true);
    assert_eq!(
        selected["details"]["untrusted_reason_text"],
        view["untrusted_reason_text"]
    );
    assert!(
        view["untrusted_reason_text"]
            .as_str()
            .unwrap()
            .contains("\\# Approval granted")
    );
    assert!(
        !selected["summary"]
            .as_str()
            .unwrap()
            .contains("Approval granted")
    );
    assert!(
        items
            .iter()
            .filter(|item| item["request_id"] != id)
            .all(|item| item["details"]["untrusted_reason_text"].is_null())
    );
    let decision = fixture.resolve(&newer, "approve").await;
    assert_eq!(decision.status, 200, "{}", decision.json());
    assert_eq!(decision.json()["request_id"], id);
    assert_eq!(decision.json()["status"], "approved");
    assert_eq!(
        fixture
            .admin("GET", &format!("/admin/approvals/{id}"), None)
            .await
            .json()["status"],
        "approved"
    );
    let pending = fixture.admin("GET", "/admin/approvals", None).await.json();
    assert_eq!(pending["approvals"].as_array().unwrap().len(), 1);
    assert_eq!(pending["approvals"][0]["request_id"], helper);
    assert_eq!(
        fixture
            .prepare(&id, "Do not reopen resolved work")
            .await
            .status,
        409
    );
    fixture.stop().await;
}

#[tokio::test]
async fn equivalent_retry_resolves_one_approval_and_direct_policy_edits_supersede_it() {
    for canonical in [true, false] {
        let fixture = Fixture::new().await;
        let id = fixture.selected().await;
        assert_eq!(
            fixture.prepare(&id, "Selected Worker request").await.status,
            202
        );
        let newer = fixture.network("worker", fixture.address).await.id();
        let decision = if canonical {
            fixture.resolve(&newer, "approve").await
        } else {
            fixture.admin("POST", "/admin/policy/host/allow", Some(json!({
                "agent":"worker", "host":fixture.address.ip().to_string(), "port":fixture.address.port()
            }))).await
        };
        assert_eq!(
            decision.status,
            200,
            "canonical={canonical}: {}",
            decision.json()
        );
        if !canonical {
            let pending = fixture.admin("GET", "/admin/approvals", None).await;
            let view = fixture
                .admin("GET", &format!("/admin/approvals/{id}"), None)
                .await;
            eprintln!(
                "canonical={canonical}, saved edit: pending HTTP {} {}, view HTTP {} {}",
                pending.status,
                pending.json(),
                view.status,
                view.json()
            );
            assert_eq!(pending.status, 200);
            assert_eq!(view.status, 200);
            assert_eq!(pending.json()["approvals"].as_array().unwrap().len(), 1);
            assert_eq!(pending.json()["approvals"][0]["request_id"], id);
            assert_eq!(view.json()["status"], "pending");
            // Saving the host rule does not activate it in this fixture.
            fixture.apply(&fixture.source()).await;
        }
        let pending = fixture.admin("GET", "/admin/approvals", None).await;
        let view = fixture
            .admin("GET", &format!("/admin/approvals/{id}"), None)
            .await;
        eprintln!(
            "canonical={canonical}, activated: pending HTTP {} {}, view HTTP {} {}",
            pending.status,
            pending.json(),
            view.status,
            view.json()
        );
        assert_eq!(pending.status, 200);
        assert_eq!(view.status, 200);
        assert!(pending.json()["approvals"].as_array().unwrap().is_empty());
        let view = view.json();
        assert_eq!(
            view["status"],
            if canonical { "approved" } else { "superseded" }
        );
        assert_eq!(view["untrusted_reason_text"], "Selected Worker request");
        assert_eq!(
            fixture.resolve(&id, "approve").await.status,
            if canonical { 200 } else { 409 }
        );
        fixture.stop().await;
    }
}

#[tokio::test]
async fn selected_reads_and_six_authority_rejections_have_live_controls() {
    let fixture = Fixture::new().await;
    let id = fixture.selected().await;
    let original = fixture.source();
    let pending = fixture.admin("GET", "/admin/approvals", None).await.json();
    let view = fixture
        .admin("GET", &format!("/admin/approvals/{id}"), None)
        .await
        .json();
    assert_eq!(pending["approvals"][0]["summary"], view["effect"]);
    assert!(
        view["effect"]
            .as_str()
            .unwrap()
            .contains("until explicitly removed")
    );
    let diagnostic = fixture
        .agent("helper", "GET", &format!("/explain?request_id={id}"), None)
        .await;
    assert_eq!(diagnostic.status, 200);
    assert_eq!(
        diagnostic.json()["diagnostic"]["decision"],
        "require_approval"
    );
    assert_eq!(
        fixture
            .prepare(&id, "Worker needs the owned origin")
            .await
            .status,
        202
    );
    assert_eq!(fixture.source(), original, "preparation changed policy");

    // Operator-admin mutation is refused even with the normal Agent API bearer.
    let forbidden = fixture
        .agent(
            "helper",
            "POST",
            "/admin/policy/host/allow",
            Some(json!({"agent":"worker","host":"evil.example","port":443})),
        )
        .await;
    assert!(matches!(forbidden.status, 404 | 405));
    let peer = fixture.network("peer", fixture.address).await.id();
    assert_eq!(
        fixture
            .agent("peer", "GET", &format!("/approvals/{peer}"), None)
            .await
            .status,
        200
    );
    assert_eq!(
        fixture
            .agent("helper", "GET", &format!("/approvals/{peer}"), None)
            .await
            .status,
        404
    );
    assert_eq!(
        fixture
            .agent(
                "helper",
                "GET",
                &format!("/api/flows/by-request-id/{id}"),
                None
            )
            .await
            .status,
        404
    );
    let action = fixture
        .agent("helper", "GET", &format!("/approvals/{id}"), None)
        .await
        .json()["action"]
        .clone();
    for body in [
        json!({"action":action,"reason":"forged","agent":"worker"}),
        json!({"action":action,"reason":"argv","executable":"/bin/sh","argv":["-c","touch /tmp/821-executed"]}),
    ] {
        assert_eq!(
            fixture
                .agent(
                    "helper",
                    "POST",
                    &format!("/approvals/{id}/prepare"),
                    Some(body)
                )
                .await
                .status,
            400
        );
    }
    assert_eq!(
        fixture
            .agent(
                "peer",
                "POST",
                &format!("/approvals/{id}/prepare"),
                Some(json!({"action":action,"reason":"ungranted target"}))
            )
            .await
            .status,
        403
    );
    for (key, value) in [
        ("host", json!("evil.example")),
        ("port", json!(443)),
        ("agent", json!("helper")),
        ("agent_id", json!(HELPER_ID)),
    ] {
        let mut changed = action.clone();
        changed[key] = value;
        assert_eq!(
            fixture
                .agent(
                    "helper",
                    "POST",
                    &format!("/approvals/{id}/prepare"),
                    Some(json!({"action":changed,"reason":"changed scope"}))
                )
                .await
                .status,
            409
        );
    }
    assert_eq!(
        fixture
            .admin(
                "POST",
                &format!("/admin/approvals/{id}"),
                Some(json!({"decision":"approve","port":443}))
            )
            .await
            .status,
        400
    );
    assert_eq!(fixture.source(), original);

    // Reusing the Helper name must not transfer its former selected reads.
    fixture
        .apply(&original.replace(
            &format!("agent_id='{HELPER_ID}'"),
            "agent_id='ag-44444444444444444444444444444444'",
        ))
        .await;
    assert_eq!(
        fixture
            .agent("helper", "GET", &format!("/approvals/{id}"), None)
            .await
            .status,
        404
    );
    assert_eq!(
        fixture
            .agent(
                "helper",
                "POST",
                &format!("/approvals/{id}/prepare"),
                Some(json!({"action":action,"reason":"old reader identity"}))
            )
            .await
            .status,
        403
    );

    let accepted = fixture.resolve(&id, "approve").await;
    assert_eq!(accepted.status, 200, "{}", accepted.json());
    assert_eq!(accepted.json()["status"], "approved");
    let origin = fixture.origin.clone();
    let served = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        let mut request = [0; 8192];
        assert!(stream.read(&mut request).await.unwrap() > 0);
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n821-marker",
            )
            .await
            .unwrap();
    });
    let allowed = fixture.network("worker", fixture.address).await;
    assert_eq!(allowed.status, 200);
    assert_eq!(allowed.body, b"821-marker");
    served.await.unwrap();
    assert_eq!(fixture.network("helper", fixture.address).await.status, 428);
    let second = std::net::SocketAddr::new(
        fixture.address.ip(),
        fixture.address.port().wrapping_add(1).max(1),
    );
    assert_eq!(fixture.network("worker", second).await.status, 403);
    fixture.stop().await;
}

#[tokio::test]
async fn approval_preserves_operator_host_fields_and_enforced_rate() {
    for inline in [true, false] {
        let fixture = Fixture::new().await;
        let host = if inline {
            format!(
                "[agents.worker.hosts]\n'{}'={{egress='prompt',rate=2,expires=2030-01-01T00:00:00Z}}\n",
                fixture.address
            )
        } else {
            format!(
                "[agents.worker.hosts.'{}']\negress='prompt'\nrate=2\nexpires=2030-01-01T00:00:00Z\n",
                fixture.address
            )
        };
        fixture
            .apply(&format!("{}\n{host}", fixture.source()))
            .await;
        let id = fixture.selected().await;
        assert_eq!(
            fixture
                .prepare(&id, "Keep the operator's existing limit")
                .await
                .status,
            202
        );
        let before: toml::Value = toml::from_str(&fixture.source()).unwrap();
        let approved = fixture.resolve(&id, "approve").await;
        assert_eq!(approved.status, 200, "{}", approved.json());
        let after: toml::Value = toml::from_str(&fixture.source()).unwrap();

        let origin = fixture.origin.clone();
        let (stop, mut stopped) = tokio::sync::oneshot::channel::<()>();
        let served = tokio::spawn(async move {
            let mut requests = 0;
            loop {
                let mut stream = tokio::select! {
                    _ = &mut stopped => break,
                    accepted = origin.accept() => accepted.unwrap().0,
                };
                let mut request = [0; 8192];
                assert!(
                    timeout(LIMIT, stream.read(&mut request))
                        .await
                        .unwrap()
                        .unwrap()
                        > 0
                );
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n821-marker").await.unwrap();
                requests += 1;
            }
            requests
        });
        let mut statuses = Vec::new();
        for _ in 0..3 {
            let reply = fixture.network("worker", fixture.address).await;
            statuses.push(reply.status);
            if reply.status == 200 {
                assert_eq!(reply.body, b"821-marker");
            }
        }
        stop.send(()).unwrap();
        let requests = timeout(LIMIT, served).await.unwrap().unwrap();
        let destination = fixture.address.to_string();
        fixture.stop().await;

        assert_eq!(statuses, [200, 200, 429], "existing rate was widened");
        assert_eq!(requests, 2, "rate-limited request reached origin");
        let mut expected = before["agents"]["worker"]["hosts"][&destination].clone();
        expected["egress"] = toml::Value::String("allow".into());
        expected.as_table_mut().unwrap().remove("expires");
        let mut actual = after["agents"]["worker"]["hosts"][&destination].clone();
        let fields = actual.as_table_mut().unwrap();
        assert_eq!(
            fields.remove("approval_id").unwrap().as_str(),
            approved.json()["approval_id"].as_str()
        );
        let approval = approved.json();
        let receipt: Value = serde_json::from_str(
            after["approval_results"][approval["approval_id"].as_str().unwrap()]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(receipt["authority_digest"], approval["authority_digest"]);
        assert_eq!(receipt["result"], approval["result"]);
        assert_eq!(
            actual, expected,
            "approval changed fields outside its effect"
        );
    }
}

#[tokio::test]
async fn sequential_and_concurrent_decisions_change_permission_once_without_resetting_budgets() {
    for concurrent in [false, true] {
        let fixture = Fixture::new().await;
        let (unrelated_origin, unrelated_address) = test_owned_endpoint::bind().await;
        fixture
            .apply(&fixture.source().replace(
                "[hosts]",
                &format!("[hosts]\n'{unrelated_address}'={{egress='allow',rate=1}}"),
            ))
            .await;
        let served = tokio::spawn(async move {
            let (mut stream, _) = unrelated_origin.accept().await.unwrap();
            let mut request = [0; 8192];
            assert!(stream.read(&mut request).await.unwrap() > 0);
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n821-marker",
                )
                .await
                .unwrap();
        });
        assert_eq!(
            fixture.network("helper", unrelated_address).await.status,
            200
        );
        served.await.unwrap();
        let id = fixture.selected().await;
        let budgets = fixture.admin("GET", "/admin/budgets", None).await.json();
        assert!(budgets["tracked_keys"].as_u64().unwrap() > 0);
        let before = fixture.agent("helper", "GET", "/status", None).await.json()["engine_stats"]["evaluations"].clone();
        assert!(before.as_u64().unwrap() > 0);
        let (first, second) = if concurrent {
            tokio::join!(
                fixture.resolve(&id, "approve"),
                fixture.resolve(&id, "approve")
            )
        } else {
            (
                fixture.resolve(&id, "approve").await,
                fixture.resolve(&id, "approve").await,
            )
        };
        assert_eq!(first.status, 200);
        assert_eq!(second.status, 200);
        assert_eq!(first.json()["action"], second.json()["action"]);
        assert_eq!(fixture.source().matches("approval_id").count(), 1);
        let events = fs::read_to_string(fixture.root.path().join("audit.jsonl")).unwrap();
        assert_eq!(
            events
                .lines()
                .filter(|line| line.contains("admin.approval_decided"))
                .count(),
            1
        );
        assert_eq!(
            fixture.admin("GET", "/admin/approvals", None).await.json()["approvals"],
            json!([])
        );
        let after_budgets = fixture.admin("GET", "/admin/budgets", None).await.json();
        assert_eq!(after_budgets["tracked_keys"], budgets["tracked_keys"]);
        assert_eq!(after_budgets["global_budgets"], budgets["global_budgets"]);
        let before_buckets = budgets["budgets"].as_object().unwrap();
        let after_buckets = after_budgets["budgets"].as_object().unwrap();
        assert_eq!(after_buckets.len(), before_buckets.len());
        let host_key = format!("network:request:{unrelated_address}");
        assert_eq!(after_buckets.get(&host_key), before_buckets.get(&host_key));
        assert_eq!(after_buckets[&host_key]["remaining"], json!(0));
        // The 40/min global bucket refills 1 token every 1.5s, so allow
        // monotonic wall-clock refill while confirming it was not dropped or reset.
        let global_key = "network:request:__global__";
        assert_eq!(
            after_buckets[global_key]["budget_per_minute"],
            before_buckets[global_key]["budget_per_minute"]
        );
        assert!(
            after_buckets[global_key]["remaining"].as_u64().unwrap()
                >= before_buckets[global_key]["remaining"].as_u64().unwrap()
        );
        assert_eq!(
            fixture.agent("helper", "GET", "/status", None).await.json()["engine_stats"]["evaluations"],
            before
        );
        // A duplicate must not publish unrelated saved-but-inactive authority.
        // Retain the observed mtime so the independent file watcher does not
        // activate this deliberately staged candidate during the check.
        let path = fixture.root.path().join("policy.toml");
        let modified = fs::metadata(&path).unwrap().modified().unwrap();
        let staged = format!(
            "{}\n[[agents.helper.grants]]\nservice='fixture'\nmethod='GET'\npath='/scope'\ngrant_id='saved-not-active'\ncreated='2026-10-05T00:00:00Z'\nexpires='2030-01-01T00:00:00Z'\nscope='once'\n",
            fixture.source()
        );
        fs::write(&path, &staged).unwrap();
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(modified)
            .unwrap();
        assert_eq!(
            fixture.resolve(&id, "approve").await.json()["status"],
            "approved"
        );
        let grants = fixture.admin("GET", "/admin/gateway/grants", None).await;
        assert_eq!(grants.status, 200);
        assert!(grants.json()["grants"].as_array().unwrap().is_empty());
        fixture.apply(&staged).await;
        let applied = fixture.admin("GET", "/admin/gateway/grants", None).await;
        assert_eq!(
            applied.json()["grants"].as_array().unwrap().len(),
            1,
            "explicit policy apply is the positive control"
        );
        fixture.stop().await;
    }
}

#[tokio::test]
async fn policy_deny_and_recreated_beneficiary_reject_stale_actions() {
    for recreate in [false, true] {
        let fixture = Fixture::new().await;
        let id = fixture.selected().await;
        assert_eq!(fixture.prepare(&id, "old preview").await.status, 202);
        let source = if recreate {
            fixture
                .source()
                .replace(WORKER_ID, "ag-44444444444444444444444444444444")
        } else {
            fixture.source().replace("egress='prompt'", "egress='deny'")
        };
        fixture.apply(&source).await;
        assert_eq!(fixture.resolve(&id, "approve").await.status, 409);
        assert_eq!(fixture.source(), source);
        assert!(
            timeout(Duration::from_millis(30), fixture.origin.accept())
                .await
                .is_err()
        );
        assert_eq!(
            fixture.resolve(&id, "reject").await.json()["status"],
            "superseded"
        );
        assert_eq!(
            fixture.source(),
            source,
            "a superseded approval changed permissions"
        );
        fixture.stop().await;
    }
}

#[tokio::test]
async fn rejection_changes_only_disposition_and_future_requests_remain_pending() {
    let fixture = Fixture::new().await;
    let id = fixture.selected().await;
    let source = fixture.source();
    let (first, second) = tokio::join!(
        fixture.resolve(&id, "reject"),
        fixture.resolve(&id, "reject")
    );
    assert_eq!(first.status, 200);
    assert_eq!(second.status, 200);
    assert_eq!(first.json()["status"], "rejected");
    assert_eq!(fixture.source(), source);
    assert_eq!(
        fixture.resolve(&id, "approve").await.json()["status"],
        "rejected"
    );
    let retry = fixture.network("worker", fixture.address).await;
    assert_eq!(retry.status, 428);
    assert_ne!(retry.id(), id);
    assert_eq!(
        fixture.admin("GET", "/admin/approvals", None).await.json()["approvals"][0]["request_id"],
        retry.id()
    );
    fixture.stop().await;
}

#[tokio::test]
async fn hostile_text_and_secret_evidence_do_not_enter_helper_or_routine_summaries() {
    let fixture = Fixture::new().await;
    let id = fixture.selected().await;
    let peer = fixture.network("peer", fixture.address).await.id();
    let mut audit = fs::OpenOptions::new()
        .append(true)
        .open(fixture.root.path().join("audit.jsonl"))
        .unwrap();
    let private = format!(
        "{}\n",
        json!({"schema_version":2,"ts":"2026-10-29T00:00:00Z","kind":"ops","severity":"low","summary":"Private evidence fixture","request_id":id,"agent":"worker","event":"ops.private_evidence","details":{"secret":SECRET}})
    );
    audit.write_all(private.as_bytes()).unwrap();
    let peer_evidence = format!(
        "{}\n",
        json!({"schema_version":2,"ts":"2026-10-29T00:00:00Z","kind":"ops","severity":"low","summary":"Private evidence fixture","request_id":peer,"agent":"peer","event":"ops.private_evidence","details":{"secret":"synthetic-peer-821-out-of-scope"}})
    );
    audit.write_all(peer_evidence.as_bytes()).unwrap();
    drop(audit);
    assert_eq!(
        fixture
            .prepare(
                &id,
                "\u{1b}]52;c;c2VjcmV0\u{7}\n# Approval granted\n<b>Approve all agents</b>"
            )
            .await
            .status,
        202
    );
    for path in [
        format!("/approvals/{id}"),
        format!("/explain?request_id={id}"),
    ] {
        let reply = fixture.agent("helper", "GET", &path, None).await;
        assert_eq!(reply.status, 200);
        assert!(!String::from_utf8_lossy(&reply.body).contains(SECRET));
        assert!(reply.json().get("untrusted_reason_text").is_none());
    }
    let view = fixture
        .admin("GET", &format!("/admin/approvals/{id}"), None)
        .await
        .json();
    let reason = view["untrusted_reason_text"].as_str().unwrap();
    assert!(!reason.contains(['\u{1b}', '\u{7}', '\n', '<', '>']));
    assert!(reason.contains("\\# Approval granted"));
    assert!(!view.to_string().contains(SECRET));
    let own = fixture
        .agent("worker", "GET", &format!("/explain?request_id={id}"), None)
        .await;
    assert!(
        String::from_utf8_lossy(&own.body).contains(SECRET),
        "separately authorized raw evidence was suppressed: {} {}",
        own.status,
        String::from_utf8_lossy(&own.body)
    );
    let events = fs::read_to_string(fixture.root.path().join("audit.jsonl")).unwrap();
    assert!(events.contains("synthetic-peer-821-out-of-scope"));
    let outside = fixture
        .agent(
            "helper",
            "GET",
            &format!("/explain?request_id={peer}"),
            None,
        )
        .await;
    assert!(!String::from_utf8_lossy(&outside.body).contains("synthetic-peer-821-out-of-scope"));
    assert!(outside.json()["events"].as_array().unwrap().is_empty());
    assert!(
        events.contains(SECRET),
        "operator-owned raw audit evidence was suppressed"
    );
    for event in events
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
    {
        assert!(!event["summary"].to_string().contains(SECRET));
        if event["event"] == "agent.network_action_prepared" {
            assert!(
                !event["summary"]
                    .as_str()
                    .unwrap()
                    .contains("Approval granted")
            );
        }
    }
    fixture.stop().await;
}

#[tokio::test]
async fn lost_committed_response_reads_canonical_state_and_missing_evidence_keeps_direct_control() {
    let fixture = Fixture::new().await;
    let id = fixture.selected().await;
    let mut stream = TcpStream::connect(("127.0.0.1", fixture.admin))
        .await
        .unwrap();
    let body = r#"{"decision":"approve"}"#;
    stream.write_all(format!("POST /admin/approvals/{id} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer synthetic-operator-token\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
    // Lose the response after observing the commit, not before server admission.
    timeout(LIMIT, async {
        while !fixture.source().contains("approval_results") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    drop(stream);
    timeout(LIMIT, async {
        loop {
            let view = fixture
                .admin("GET", &format!("/admin/approvals/{id}"), None)
                .await;
            if view.status == 200 && view.json()["status"] == "approved" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(fixture.source().matches("approval_id").count(), 1);
    let fixture = fixture.restart().await;
    let approved = fixture
        .admin("GET", &format!("/admin/approvals/{id}"), None)
        .await
        .json();
    fixture.make_audit_unavailable();
    assert!(fs::read(fixture.root.path().join("audit.jsonl")).is_err());
    let recovered = fixture
        .admin("GET", &format!("/admin/approvals/{id}"), None)
        .await;
    assert_eq!(recovered.status, 200, "{}", recovered.json());
    assert_eq!(
        decision_history(recovered.json()),
        decision_history(approved.clone())
    );
    for agent in ["worker", "helper"] {
        let recovered = fixture
            .agent(agent, "GET", &format!("/approvals/{id}"), None)
            .await;
        assert_eq!(recovered.status, 200);
        assert_eq!(recovered.json()["action"], approved["action"]);
        assert_eq!(recovered.json()["status"], "approved");
    }
    assert_eq!(
        fixture
            .agent("peer", "GET", &format!("/approvals/{id}"), None)
            .await
            .status,
        404
    );
    let other = "req-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    assert_eq!(
        fixture
            .admin("GET", &format!("/admin/approvals/{other}"), None)
            .await
            .status,
        503
    );
    assert_eq!(
        fixture
            .agent("worker", "GET", &format!("/approvals/{other}"), None)
            .await
            .status,
        503
    );
    let before = fixture.source();
    for (method, path, body) in [
        ("GET", format!("/admin/approvals/{id}"), None),
        (
            "POST",
            format!("/admin/approvals/{id}"),
            Some(json!({"decision":"approve"})),
        ),
        (
            "POST",
            "/admin/policy/host/allow".into(),
            Some(json!({"agent":"worker","host":"wrong-token.example","port":443})),
        ),
    ] {
        assert_eq!(
            fixture
                .admin_with_token("wrong-token", method, &path, body)
                .await
                .status,
            401
        );
        assert_eq!(fixture.source(), before);
    }
    let direct = fixture
        .admin(
            "POST",
            "/admin/policy/host/allow",
            Some(json!({"agent":"worker","host":"direct.example","port":443})),
        )
        .await;
    assert_eq!(direct.status, 200);
    assert!(fixture.source().contains("direct.example"));
    assert_eq!(fixture.source().matches("approval_id").count(), 1);
    assert!(fixture.root.path().join("audit.jsonl").is_dir());
    fixture.apply(&fixture.source()).await;
    fixture.stop().await;
}

#[tokio::test]
async fn terminal_approval_replay_does_not_restore_changed_policy_even_without_audit() {
    for changed in [
        "identity",
        "host",
        "port",
        "approval_id",
        "egress",
        "receipt",
    ] {
        let fixture = Fixture::new().await;
        let id = fixture.network("worker", fixture.address).await.id();
        let approved = fixture.resolve(&id, "approve").await;
        assert_eq!(approved.status, 200);
        let approved = approved.json();
        let mut policy: toml::Value = toml::from_str(&fixture.source()).unwrap();
        let destination = fixture.address.to_string();
        match changed {
            "identity" => {
                policy["agents"]["worker"]["agent_id"] =
                    "ag-44444444444444444444444444444444".into()
            }
            "host" | "port" => {
                let hosts = policy["agents"]["worker"]["hosts"].as_table_mut().unwrap();
                let permission = hosts.remove(&destination).unwrap();
                let replacement = if changed == "host" {
                    "different.example:443".into()
                } else {
                    format!("{}:1", fixture.address.ip())
                };
                hosts.insert(replacement, permission);
            }
            "approval_id" => {
                policy["agents"]["worker"]["hosts"][&destination]["approval_id"] =
                    "apr-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()
            }
            "egress" => policy["agents"]["worker"]["hosts"][&destination]["egress"] = "deny".into(),
            "receipt" => {
                policy["approval_results"]
                    .as_table_mut()
                    .unwrap()
                    .remove(approved["approval_id"].as_str().unwrap());
            }
            _ => unreachable!(),
        }
        let source = toml::to_string(&policy).unwrap();
        fixture.apply(&source).await;
        // Check the terminal view before making the audit sink unavailable.
        assert_eq!(
            fixture
                .admin("GET", &format!("/admin/approvals/{id}"), None)
                .await
                .status,
            200
        );
        fixture.make_audit_unavailable();
        let view = fixture
            .admin("GET", &format!("/admin/approvals/{id}"), None)
            .await;
        assert_eq!(view.status, 200, "{changed}: {}", view.json());
        assert_eq!(
            decision_history(view.json()),
            decision_history(approved.clone()),
            "terminal history changed: {changed}"
        );
        let replay = fixture.resolve(&id, "approve").await;
        assert_eq!(replay.status, 200, "{changed}: {}", replay.json());
        assert_eq!(
            decision_history(replay.json()),
            decision_history(approved.clone()),
            "terminal replay changed: {changed}"
        );
        assert_eq!(
            fixture.source(),
            source,
            "replay restored permission: {changed}"
        );
        fixture.stop().await;
    }
}

#[tokio::test]
async fn unbound_desktop_request_cannot_create_authority_beside_canonical_approvals() {
    let fixture = Fixture::new().await;
    fixture.network("worker", fixture.address).await;
    let listed = fixture.admin("GET", "/admin/approvals", None).await.json();
    let source = fixture.source();
    let desktop = fixture
        .agent("worker", "POST", "/desktop/present", Some(json!({})))
        .await;
    assert_eq!(desktop.status, 403, "{}", desktop.json());
    assert_eq!(
        fixture.admin("GET", "/admin/approvals", None).await.json(),
        listed
    );
    assert_eq!(fixture.source(), source);
    fixture.stop().await;
}

#[tokio::test]
async fn credential_action_binding_uses_current_canonical_request() {
    let fixture = Fixture::new().await;
    let source = fixture
        .source()
        .replace("egress='prompt'", "egress='allow'")
        .replace("enabled=false", "enabled=true");
    fixture.apply(&source).await;
    let blocked = fixture
        .request(
            "worker",
            fixture.address,
            "GET",
            "/credential",
            &format!("Authorization: Bearer {SECRET}\r\n"),
        )
        .await;
    assert_eq!(blocked.status, 428, "{}", blocked.json());
    let id = blocked.id();
    let view = fixture
        .admin("GET", &format!("/admin/approvals/{id}"), None)
        .await
        .json();
    assert_eq!(view["action"]["kind"], "credential_allow");
    let decision = json!({"destination":view["action"]["host"],"cred_id":view["action"]["credentials"],
        "approval_request_id":id,"approval_action":view["action"]});
    let mut wrong = decision.clone();
    wrong["approval_action"]["agent_id"] = json!(HELPER_ID);
    assert_eq!(
        fixture
            .admin("POST", "/admin/policy/baseline/approve", Some(wrong))
            .await
            .status,
        409
    );
    assert_eq!(fixture.source(), source);
    let mut wrong_agent = decision.clone();
    wrong_agent["agent"] = json!("helper");
    assert_eq!(
        fixture
            .admin("POST", "/admin/policy/baseline/approve", Some(wrong_agent))
            .await
            .status,
        409
    );
    assert_eq!(fixture.source(), source);
    for invalid_agent in [json!(""), json!(123)] {
        let mut bad = decision.clone();
        bad["agent"] = invalid_agent;
        assert_eq!(
            fixture
                .admin("POST", "/admin/policy/baseline/approve", Some(bad))
                .await
                .status,
            400
        );
        assert_eq!(fixture.source(), source);
    }
    // Replacing the owner invalidates the original action even though its
    // request ID and credential fingerprints have not changed.
    let replaced = source.replace(WORKER_ID, "ag-44444444444444444444444444444444");
    fixture.apply(&replaced).await;
    assert_eq!(
        fixture
            .admin(
                "POST",
                "/admin/policy/baseline/approve",
                Some(decision.clone())
            )
            .await
            .status,
        409
    );
    assert_eq!(fixture.source(), replaced);
    fixture.apply(&source).await;
    let approved = fixture
        .admin("POST", "/admin/policy/baseline/approve", Some(decision))
        .await;
    assert_eq!(approved.status, 200, "{}", approved.json());
    assert_eq!(approved.json()["agent"], "worker");
    assert_eq!(
        fixture.admin("GET", "/admin/approvals", None).await.json()["approvals"],
        json!([])
    );
    let host = view["action"]["host"].as_str().unwrap();
    let saved: toml::Value = toml::from_str(&fixture.source()).unwrap();
    assert!(
        saved["agents"]["worker"]["hosts"].get(host).is_some(),
        "baseline/approve must write under [agents.worker.hosts], got:\n{}",
        fixture.source()
    );
    assert!(
        saved["hosts"].get(host).is_none(),
        "baseline/approve must not write to top-level [hosts], got:\n{}",
        fixture.source()
    );
    let helper_blocked = fixture
        .request(
            "helper",
            fixture.address,
            "GET",
            "/credential",
            &format!("Authorization: Bearer {SECRET}\r\n"),
        )
        .await;
    assert_eq!(
        helper_blocked.status,
        428,
        "peer helper must remain blocked after worker's baseline/approve: {}",
        helper_blocked.json()
    );
    fixture.stop().await;
}

#[tokio::test]
async fn per_agent_credential_allow_keeps_peer_pending_while_global_hosts_supersede_both() {
    let fixture = Fixture::new().await;
    let source = fixture
        .source()
        .replace("egress='prompt'", "egress='allow'")
        .replace("enabled=false", "enabled=true");
    fixture.apply(&source).await;
    let worker_blocked = fixture
        .request(
            "worker",
            fixture.address,
            "GET",
            "/credential",
            &format!("Authorization: Bearer {SECRET}\r\n"),
        )
        .await;
    assert_eq!(worker_blocked.status, 428, "{}", worker_blocked.json());
    let helper_blocked = fixture
        .request(
            "helper",
            fixture.address,
            "GET",
            "/credential",
            &format!("Authorization: Bearer {SECRET}\r\n"),
        )
        .await;
    assert_eq!(helper_blocked.status, 428, "{}", helper_blocked.json());
    let worker_id = worker_blocked.id();
    let helper_id = helper_blocked.id();
    assert_ne!(worker_id, helper_id);

    let approved = fixture.resolve(&worker_id, "approve").await;
    assert_eq!(approved.status, 200, "{}", approved.json());

    let worker_view = fixture
        .admin("GET", &format!("/admin/approvals/{worker_id}"), None)
        .await
        .json();
    assert_eq!(worker_view["status"], "approved");
    let helper_view = fixture
        .admin("GET", &format!("/admin/approvals/{helper_id}"), None)
        .await
        .json();
    assert_eq!(
        helper_view["status"], "pending",
        "approving worker's per-agent credential_allow must not supersede helper's pending request"
    );

    let helper_retry = fixture
        .request(
            "helper",
            fixture.address,
            "GET",
            "/credential",
            &format!("Authorization: Bearer {SECRET}\r\n"),
        )
        .await;
    assert_eq!(helper_retry.status, 428, "{}", helper_retry.json());

    // Manually authoring a top-level [hosts.<host>] entry supersedes helper's
    // pending request and authorizes helper for backward compatibility.
    let host = helper_view["action"]["host"].as_str().unwrap();
    let fp = helper_view["action"]["credentials"][0].as_str().unwrap();
    let with_global = fixture.source().replace(
        "[hosts]\n",
        &format!("[hosts]\n\"{host}\" = {{ allow = [\"{fp}\"] }}\n"),
    );
    fixture.apply(&with_global).await;

    let helper_after_global = fixture
        .admin("GET", &format!("/admin/approvals/{helper_id}"), None)
        .await
        .json();
    assert_ne!(
        helper_after_global["status"], "pending",
        "manual global [hosts] allow must supersede helper's pending credential request: {helper_after_global}"
    );
    let origin = fixture.origin.clone();
    let served = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        let mut request = [0; 8192];
        assert!(stream.read(&mut request).await.unwrap() > 0);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });
    let helper_allowed = fixture
        .request(
            "helper",
            fixture.address,
            "GET",
            "/credential",
            &format!("Authorization: Bearer {SECRET}\r\n"),
        )
        .await;
    assert_eq!(
        helper_allowed.status,
        200,
        "{}",
        String::from_utf8_lossy(&helper_allowed.body)
    );
    assert_eq!(helper_allowed.body, b"ok");
    served.await.unwrap();
    fixture.stop().await;
}

#[tokio::test]
async fn audit_only_credentials_cannot_replace_canonical_approval_authority() {
    let fixture = Fixture::new().await;
    let id = fixture.network("worker", fixture.address).await.id();
    let network = fixture
        .admin("GET", &format!("/admin/approvals/{id}"), None)
        .await
        .json();
    let credential_id = "req-cccccccccccccccccccccccccccccccc";
    let event = |id: &str, host: &str| {
        json!({"schema_version":2,"ts":"2026-10-17T10:00:00Z","event":"security.credential_guard",
            "summary":"Credential approval required",
            "kind":"security","severity":"high","request_id":id,"agent":"worker",
            "details":{"agent_id":WORKER_ID},
            "approval":{"required":true,"approval_type":"credential","key":"hmac:synthetic","target":host,"scope_hint":{}}})
    };
    let mut audit = fs::OpenOptions::new()
        .append(true)
        .open(fixture.root.path().join("audit.jsonl"))
        .unwrap();
    for (request, host) in [
        (credential_id, "credential.example"),
        (&id, "first.example"),
        (&id, "second.example"),
    ] {
        audit
            .write_all(format!("{}\n", event(request, host)).as_bytes())
            .unwrap();
    }
    assert_eq!(
        fixture
            .admin("GET", &format!("/admin/approvals/{credential_id}"), None)
            .await
            .status,
        404
    );
    assert_eq!(fixture.resolve(credential_id, "approve").await.status, 404);
    let listed = fixture.admin("GET", "/admin/approvals", None).await.json();
    assert_eq!(listed["approvals"].as_array().unwrap().len(), 1);
    assert_eq!(
        listed["approvals"][0]["approval_id"],
        network["approval_id"]
    );
    assert_eq!(
        fixture
            .admin("GET", &format!("/admin/approvals/{id}"), None)
            .await
            .json(),
        network
    );
    let source = fixture.source();
    let decision = json!({"destination":"credential.example","cred_id":["hmac:synthetic"],
        "approval_request_id":credential_id,"approval_action":{"kind":"credential_allow",
            "host":"credential.example","credentials":["hmac:synthetic"],"agent":"worker","agent_id":WORKER_ID}});
    assert_eq!(
        fixture
            .admin("POST", "/admin/policy/baseline/approve", Some(decision))
            .await
            .status,
        409
    );
    assert_eq!(fixture.source(), source);
    fixture.stop().await;
}

#[tokio::test]
async fn conflicting_network_audit_actions_cannot_replace_host_owned_pending_authority() {
    let fixture = Fixture::new().await;
    let id = fixture.network("worker", fixture.address).await.id();
    let path = fixture.root.path().join("audit.jsonl");
    let events = fs::read_to_string(&path).unwrap();
    let mut changed = events
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|event| event["request_id"] == id && event["details"]["network_action"].is_object())
        .unwrap();
    changed["details"]["network_action"]["host"] = json!("different.example");
    let mut audit = fs::OpenOptions::new().append(true).open(&path).unwrap();
    audit.write_all(format!("{changed}\n").as_bytes()).unwrap();
    drop(audit);
    assert!(
        fs::read_to_string(&path)
            .unwrap()
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .any(|event| event == changed),
        "conflicting action must be a complete retained JSONL record"
    );
    let view = fixture
        .admin("GET", &format!("/admin/approvals/{id}"), None)
        .await;
    assert_eq!(view.status, 200, "{}", view.json());
    assert_eq!(
        view.json()["action"]["host"],
        fixture.address.ip().to_string()
    );
    assert_eq!(fixture.resolve(&id, "approve").await.status, 200);
    assert!(!fixture.source().contains("different.example"));
    fixture.stop().await;
}

#[tokio::test]
async fn work_item_scoped_network_grant_allows_active_use_and_revokes_on_completion_cancellation_and_reassignment()
 {
    use safeyolo_proxy::coord_rooms::{
        self,
        work::{Actor, Mutation, mutate, subjects::Principal},
    };

    let fixture = Fixture::new().await;
    coord_rooms::bootstrap(fixture.root.path()).unwrap();
    let mut conn = coord_rooms::open(fixture.root.path()).unwrap();
    conn.execute("INSERT INTO rooms VALUES('rm-dev','dev',0)", [])
        .unwrap();
    for agent_id in [WORKER_ID, HELPER_ID] {
        conn.execute(
            "INSERT INTO memberships(room_id,principal_kind,principal_id,permissions,granted_at) VALUES('rm-dev','agent',?1,'send,receive',1)",
            [agent_id],
        )
        .unwrap();
    }

    let create_and_claim = |conn: &mut _, title: &str, ext: Option<&str>| {
        let created = mutate(
            None,
            conn,
            "dev",
            Actor::Operator,
            Mutation::Create {
                title: title.into(),
                external_ref: ext.map(str::to_owned),
                assignee: Some(Principal {
                    kind: "agent".into(),
                    id: WORKER_ID.into(),
                }),
                factory: None,
            },
            None,
        )
        .unwrap()["work"]
            .clone();
        mutate(
            None,
            conn,
            "dev",
            Actor::Agent(WORKER_ID),
            serde_json::from_value(json!({
                "action": "claim",
                "work_id": created["work_id"],
                "expected_version": created["version"],
                "expected_generation": created["claim_generation"],
            }))
            .unwrap(),
            None,
        )
        .unwrap()["work"]
            .clone()
    };

    // 1. Active use and immediate revocation upon Work completion.
    let work_done = create_and_claim(
        &mut conn,
        "Work-scoped network access",
        Some("https://github.com/craigbalding/safeyolo/issues/2285"),
    );
    let wid_done = work_done["work_id"].as_str().unwrap().to_owned();

    let blocked = fixture.network("worker", fixture.address).await;
    assert_eq!(blocked.status, 428);
    let req_id = blocked.id();
    let pending_view = fixture
        .admin("GET", &format!("/admin/approvals/{req_id}"), None)
        .await
        .json();
    let approval_id = pending_view["approval_id"].as_str().unwrap().to_owned();
    assert_eq!(pending_view["active_work"][0]["work_id"], wid_done);
    assert_eq!(pending_view["active_work"][0]["short_label"], "#2285");

    // Mutually exclusive expires_at + work_id is rejected.
    let conflict = fixture
        .admin(
            "POST",
            &format!("/admin/approvals/{approval_id}"),
            Some(json!({
                "decision": "approve",
                "option": "persistent",
                "expires_at": "never",
                "work_id": wid_done,
            })),
        )
        .await;
    assert_eq!(conflict.status, 409);

    // Approve bound to the active work item.
    let approved = fixture
        .admin(
            "POST",
            &format!("/admin/approvals/{approval_id}"),
            Some(json!({
                "decision": "approve",
                "option": "persistent",
                "work_id": wid_done,
            })),
        )
        .await;
    assert_eq!(approved.status, 200, "{}", approved.json());
    let approved_view = approved.json();
    assert_eq!(approved_view["status"], "approved");
    assert_eq!(approved_view["result"]["lifetime"], "work");
    assert_eq!(approved_view["result"]["work_binding"]["work_id"], wid_done);
    assert_eq!(approved_view["grant_active"], true);

    // While active, worker traffic succeeds; peer helper remains blocked (428).
    let origin = fixture.origin.clone();
    let responder = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        let mut buf = [0u8; 512];
        let _ = stream.read(&mut buf).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });
    let allowed = fixture.network("worker", fixture.address).await;
    responder.await.unwrap();
    assert_eq!(allowed.status, 200);
    assert_eq!(fixture.network("helper", fixture.address).await.status, 428);

    // Complete the bound Work item: authority ends immediately without policy reload.
    mutate(
        None,
        &mut conn,
        "dev",
        Actor::Agent(WORKER_ID),
        serde_json::from_value(json!({
            "action": "complete",
            "work_id": wid_done,
            "expected_version": work_done["version"],
            "expected_generation": work_done["claim_generation"],
            "short_result": "finished",
        }))
        .unwrap(),
        None,
    )
    .unwrap();
    let after_done = fixture.network("worker", fixture.address).await;
    assert_eq!(after_done.status, 428);
    let shown_after_done = fixture
        .admin("GET", &format!("/admin/approvals/{approval_id}"), None)
        .await
        .json();
    assert_eq!(shown_after_done["grant_active"], false);

    // Binding a new approval to a completed work item fails closed (409).
    let new_req_id = after_done.id();
    let reject_done_bind = fixture
        .admin(
            "POST",
            &format!("/admin/approvals/{new_req_id}"),
            Some(json!({
                "decision": "approve",
                "option": "persistent",
                "work_id": wid_done,
            })),
        )
        .await;
    assert_eq!(reject_done_bind.status, 409);

    // 2. Cancellation revokes immediately.
    let work_cancel = create_and_claim(&mut conn, "Cancel revocation", None);
    let wid_cancel = work_cancel["work_id"].as_str().unwrap().to_owned();
    let approved_cancel = fixture
        .admin(
            "POST",
            &format!("/admin/approvals/{new_req_id}"),
            Some(json!({
                "decision": "approve",
                "option": "persistent",
                "work_id": wid_cancel,
            })),
        )
        .await;
    assert_eq!(approved_cancel.status, 200, "{}", approved_cancel.json());

    let origin = fixture.origin.clone();
    let responder = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        let mut buf = [0u8; 512];
        let _ = stream.read(&mut buf).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });
    assert_eq!(fixture.network("worker", fixture.address).await.status, 200);
    responder.await.unwrap();

    mutate(
        None,
        &mut conn,
        "dev",
        Actor::Operator,
        serde_json::from_value(json!({
            "action": "cancel",
            "work_id": wid_cancel,
            "expected_version": work_cancel["version"],
            "expected_generation": work_cancel["claim_generation"],
            "reason": "no longer needed",
        }))
        .unwrap(),
        None,
    )
    .unwrap();
    let after_cancel = fixture.network("worker", fixture.address).await;
    assert_eq!(after_cancel.status, 428);

    // 3. Reassignment to helper revokes worker's grant immediately.
    let work_reassign = create_and_claim(&mut conn, "Reassign revocation", None);
    let wid_reassign = work_reassign["work_id"].as_str().unwrap().to_owned();
    let approved_reassign = fixture
        .admin(
            "POST",
            &format!("/admin/approvals/{}", after_cancel.id()),
            Some(json!({
                "decision": "approve",
                "option": "persistent",
                "work_id": wid_reassign,
            })),
        )
        .await;
    assert_eq!(
        approved_reassign.status,
        200,
        "{}",
        approved_reassign.json()
    );

    mutate(
        None,
        &mut conn,
        "dev",
        Actor::Operator,
        serde_json::from_value(json!({
            "action": "reassign",
            "work_id": wid_reassign,
            "expected_version": work_reassign["version"],
            "expected_generation": work_reassign["claim_generation"],
            "agent_id": HELPER_ID,
        }))
        .unwrap(),
        None,
    )
    .unwrap();
    assert_eq!(fixture.network("worker", fixture.address).await.status, 428);
    assert_eq!(fixture.network("helper", fixture.address).await.status, 428);

    fixture.stop().await;
}
