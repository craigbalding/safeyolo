//! Real local HTTP source/approval boundaries with controlled ingress runs.
//! This fixture does not establish the separate installed model-led journey.
#![cfg(target_os = "linux")]
use serde_json::{Value, json};
use std::{fs, time::Duration};

#[path = "diagnostic_disclosure/client.rs"]
mod client;
#[path = "support/controlled_runs.rs"]
mod controlled_runs;
#[path = "diagnostic_disclosure/coord.rs"]
mod coord;
#[path = "support/shared_approvals.rs"]
#[allow(dead_code)]
mod fixture;
#[path = "diagnostic_disclosure/incidents.rs"]
mod incidents;
#[path = "support/operator_pty.rs"]
mod operator_pty;
#[path = "support/runsc_cmdline.rs"]
mod runsc_cmdline;
mod test_owned_endpoint;
use fixture::{Fixture, HELPER_ID, WORKER_ID};
const PEER_ID: &str = "ag-33333333333333333333333333333333";
const RUN: &str = "0123456789abcdef0123456789abcdef";

struct ManagedResourceBroker(std::path::PathBuf);
struct PausedResourceBroker(i32);
impl Drop for PausedResourceBroker {
    fn drop(&mut self) {
        // Resume only the child suspended by this test, including after failure.
        unsafe {
            libc::kill(self.0, libc::SIGCONT);
        }
    }
}
struct ResourceBrokerChild(std::process::Child);
impl Drop for ResourceBrokerChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl Drop for ManagedResourceBroker {
    fn drop(&mut self) {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_safeyolo"))
            .env(safeyolo_proxy::host_root::ENVIRONMENT, "1")
            .arg("--instance-dir")
            .arg(&self.0)
            .args(["coord", "stop"])
            .output();
        if !output.is_ok_and(|o| o.status.success()) {
            eprintln!(
                "owned resource-test broker cleanup failed at {}",
                self.0.display()
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resource_diagnosis_reads_real_nats_backlog_and_jetstream_accounting() {
    use futures_util::StreamExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let f = Fixture::with_installed_settings().await;
    let binary =
        std::env::var_os("SAFEYOLO_COORD_NATS_BINARY").expect("set the pinned NATS executable");
    let ports = [
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
    ];
    let selected = [
        ports[0].local_addr().unwrap().port(),
        ports[1].local_addr().unwrap().port(),
    ];
    drop(ports);
    let saved = safeyolo_proxy::coord_rooms::start(
        f.root.path(),
        Some(std::path::Path::new(&binary)),
        Some(selected[0]),
        Some(selected[1]),
    )
    .await
    .unwrap();
    let owned = ManagedResourceBroker(f.root.path().to_owned());
    let password = zeroize::Zeroizing::new(
        fs::read_to_string(f.root.path().join("data/coord/nats/creds")).unwrap(),
    );
    let client = async_nats::ConnectOptions::new()
        .user_and_password("safeyolo".into(), password.trim().into())
        .connect(format!("nats://127.0.0.1:{}", selected[0]))
        .await
        .unwrap();
    let js = async_nats::jetstream::new(client.clone());
    let stream = js
        .create_stream(async_nats::jetstream::stream::Config {
            name: "RESOURCE_TEST".into(),
            subjects: vec!["resource.test".into()],
            storage: async_nats::jetstream::stream::StorageType::Memory,
            ..Default::default()
        })
        .await
        .unwrap();
    let consumer = stream
        .create_consumer(async_nats::jetstream::consumer::pull::Config {
            durable_name: Some("resource-test".into()),
            ack_wait: Duration::from_millis(50),
            ..Default::default()
        })
        .await
        .unwrap();
    for _ in 0..3 {
        js.publish(
            "resource.test",
            bytes::Bytes::from_static(b"private diagnostic fixture"),
        )
        .await
        .unwrap()
        .await
        .unwrap();
    }
    let mut delivery = consumer.fetch().max_messages(1).messages().await.unwrap();
    let _unacked = delivery.next().await.unwrap().unwrap();
    let mut slow = tokio::io::BufReader::new(
        tokio::net::TcpStream::connect(("127.0.0.1", selected[0]))
            .await
            .unwrap(),
    );
    slow.get_mut()
        .write_all(
            format!(
                "CONNECT {}\r\nSUB resource.buffer 1\r\nPING\r\n",
                json!({"user":"safeyolo","pass":password.trim(),"verbose":false})
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let mut line = String::new();
            assert!(slow.read_line(&mut line).await.unwrap() > 0);
            if line.trim() == "PONG" {
                break;
            }
        }
    })
    .await
    .unwrap();
    let payload = bytes::Bytes::from(vec![b'x'; 1024 * 1024]);
    for _ in 0..16 {
        client
            .publish("resource.buffer", payload.clone())
            .await
            .unwrap();
    }
    client.flush().await.unwrap();
    let report = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let reply = f.admin("GET", "/admin/resources?deep=true", None).await;
            assert_eq!(reply.status, 200);
            let report = reply.json();
            if report["nats"]["connections_page"]["clients"]
                .as_array()
                .is_some_and(|clients| {
                    clients
                        .iter()
                        .any(|c| c["pending_bytes"].as_u64().unwrap_or(0) > 0)
                })
            {
                break report;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the controlled nonreading client must expose pending broker bytes");
    assert_eq!(report["nats"]["status"], "observed");
    assert_eq!(report["nats"]["process"]["pid"], saved["pid"]);
    assert!(report["nats"]["process"]["rss_bytes"].as_u64().unwrap() > 0);
    assert!(
        report["nats"]["jetstream"]["memory_bytes"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert_eq!(report["nats"]["jetstream"]["file_bytes"], 0);
    let stream = report["nats"]["jetstream"]["detail"]["streams"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "RESOURCE_TEST")
        .unwrap();
    assert_eq!(stream["messages"], 3);
    assert_eq!(stream["consumers"][0]["ack_pending"], 1);
    assert_eq!(stream["consumers"][0]["pending"], 2);
    assert!(!report.to_string().contains("private diagnostic fixture"));
    assert!(!report.to_string().contains(password.trim()));
    assert!(!report.to_string().contains("resource.buffer"));
    drop((slow, client, js, consumer, _unacked));
    let paused = PausedResourceBroker(saved["pid"].as_i64().unwrap() as i32);
    assert_eq!(unsafe { libc::kill(paused.0, libc::SIGSTOP) }, 0);
    let unavailable = f.admin("GET", "/admin/resources", None).await.json();
    assert_eq!(unavailable["nats"]["status"], "unavailable");
    drop(paused);
    let recovered = f.admin("GET", "/admin/resources", None).await.json();
    assert_eq!(recovered["nats"]["status"], "observed");
    safeyolo_proxy::coord_rooms::stop(f.root.path())
        .await
        .unwrap();
    let stopped = f.admin("GET", "/admin/resources", None).await.json();
    assert_eq!(stopped["nats"]["status"], "not_configured");
    // Start the same owned, verified executable/config path without JetStream.
    // This is a private broker fixture, never a running factory broker.
    let directory = f.root.path().join("data/coord/nats");
    let config = directory.join("server.conf");
    let without_js = fs::read_to_string(&config)
        .unwrap()
        .lines()
        .filter(|line| !line.starts_with("jetstream "))
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&config, without_js).unwrap();
    let child = ResourceBrokerChild(
        std::process::Command::new(directory.join("bin/2.14.5/nats-server"))
            .args(["--config"])
            .arg(&config)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    let pid = child.0.id();
    // Bind the fixture record to this actual Linux process birth, matching the
    // current production identity producer rather than reusing the stopped PID.
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let start = stat
        .rsplit_once(')')
        .unwrap()
        .1
        .split_whitespace()
        .nth(19)
        .unwrap();
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    let mut saved = saved;
    saved["pid"] = json!(pid);
    saved["token"] = json!(format!("linux:{}:{pid}:{start}", boot.trim()));
    fs::write(
        directory.join("process.json"),
        serde_json::to_vec(&saved).unwrap(),
    )
    .unwrap();
    let disabled = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let report = f
                .admin("GET", "/admin/resources?deep=true", None)
                .await
                .json();
            if report["nats"]["status"] == "observed" {
                break report;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(disabled["nats"]["jetstream"]["status"], "disabled");
    drop(child);
    drop(owned);
    f.stop().await;
}

#[tokio::test]
async fn resource_diagnosis_uses_the_operator_and_scoped_disclosure_boundaries() {
    let f = Fixture::with_installed_settings().await;
    let _runs = runs(&f);
    for agent in ["helper", "worker", "peer"] {
        assert_eq!(f.network(agent, f.address).await.status, 428);
    }
    let operator = f.admin("GET", "/admin/resources?deep=true", None).await;
    assert_eq!(operator.status, 200, "{}", operator.json());
    let report = operator.json();
    assert_eq!(report["retained_traffic"]["status"], "observed");
    assert!(report["retained_traffic"]["flows"].as_u64().unwrap() >= 3);
    assert!(report["proxy_process"]["rss_bytes"].as_u64().unwrap() > 0);
    assert!(report["retained_traffic"]["duplicates"].is_object());
    fs::write(f.root.path().join("config.toml"),"policy_file='policy.toml'\nreadiness_file='ready.json'\nadmin_api_token_file='admin_token'\nadmin_port=0\n").unwrap();
    for structured in [false, true] {
        let root = f.root.path().to_owned();
        let output = tokio::task::spawn_blocking(move || {
            let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_safeyolo"));
            cmd.env(safeyolo_proxy::host_root::ENVIRONMENT, "1")
                .arg("--instance-dir")
                .arg(root)
                .arg("resources");
            if structured {
                cmd.arg("--json");
            } else {
                cmd.arg("--deep");
            }
            cmd.output().unwrap()
        })
        .await
        .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        if structured {
            let output: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(output["instance_id"], "sy-11111111111111111111111111111111");
        } else {
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains("Resource diagnosis for the selected instance"));
            assert!(text.contains("Largest measured retained payload owners"));
        }
    }
    assert_eq!(
        f.admin_with_token("wrong", "GET", "/admin/resources", None)
            .await
            .status,
        401
    );
    let mut selected = request("resource-subjects", false, vec!["helper"]);
    selected["scope"]["audit"] = json!(false);
    selected["scope"]["system_categories"] = json!(["resource_detail"]);
    let pending = submit(&f, selected).await;
    let id = pending["approval_id"].as_str().unwrap();
    let input = json!({"operation_id":"resource-read","grant":id,"filter":{"sources":["resource_detail"],"resource_deep":true}});
    assert_eq!(query(&f, input.clone()).await.status, 403);
    let mut broad = request("resource-instance-explanation", false, vec!["helper"]);
    broad["scope"]["audit"] = json!(false);
    broad["scope"]["system_categories"] = json!(["resource_instance_detail"]);
    let broad = submit(&f, broad).await;
    let broad_id = broad["approval_id"].as_str().unwrap().to_owned();
    let root = f.root.path().to_owned();
    let shown_id = broad_id.clone();
    let (shown, explained) = tokio::task::spawn_blocking(move || {
        let run = |command: &str| {
            let output = std::process::Command::new(env!("CARGO_BIN_EXE_safeyolo"))
                .env(safeyolo_proxy::host_root::ENVIRONMENT, "1")
                .arg("--instance-dir")
                .arg(&root)
                .args(["approvals", command, &shown_id])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap()
        };
        (run("show"), run("explain"))
    })
    .await
    .unwrap();
    let collapse = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    let shown_flat = collapse(&shown);
    assert!(
        shown_flat.contains("all agents' resource details in this instance")
            && shown_flat.contains("peers outside the selected agents"),
        "{shown}"
    );
    let explanation_flat = collapse(&explained);
    assert!(
        explanation_flat.contains("all agents' resource details in this instance")
            && explanation_flat.contains("peers outside the selected agents"),
        "{explained}"
    );
    assert_eq!(
        f.admin(
            "POST",
            &format!("/admin/approvals/{broad_id}"),
            Some(json!({"decision":"reject"}))
        )
        .await
        .status,
        200
    );
    assert_eq!(
        query(
            &f,
            json!({"operation_id":"resource-rejected","grant":broad_id})
        )
        .await
        .status,
        403
    );
    approve(&f, id).await;
    let disclosed = query(&f, input.clone()).await;
    assert_eq!(disclosed.status, 200, "{}", disclosed.json());
    let disclosed = disclosed.json();
    assert!(
        !disclosed["rows"].as_array().unwrap().is_empty(),
        "{disclosed}"
    );
    for row in disclosed["rows"].as_array().unwrap() {
        assert_eq!(row["subject_id"], HELPER_ID);
        let report = &row["record"]["observation"];
        assert!(report["proxy_process"].is_null());
        assert!(report["recent"].is_null());
        assert!(!report.to_string().contains("peer"));
        assert!(
            report["retained_traffic"]["contributors"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["agent"] == "helper")
        );
    }
    let mut wrong = input.clone();
    wrong["filter"]["subject_ids"] = json!([PEER_ID]);
    assert_eq!(query(&f, wrong).await.status, 400);
    let mut outside = input.clone();
    outside["filter"]["sources"] = json!(["resource_instance_detail"]);
    assert_eq!(query(&f, outside).await.status, 403);
    // A cached all-run aggregate must not survive a newly narrowed run scope.
    let mut proposal = json!({"expected_revision":disclosed["applied_scope"]["acknowledgment"],"grant":disclosed["applied_scope"]});
    proposal["grant"]["diagnostics"]["runs"][HELPER_ID] = json!([RUN]);
    let preview = f
        .admin(
            "POST",
            &format!("/admin/support-grants/{id}/preview"),
            Some(proposal.clone()),
        )
        .await;
    assert_eq!(preview.status, 200, "{}", preview.json());
    proposal["grant"] = preview.json()["after"].clone();
    proposal["grant"]["acknowledgment"] = preview.json()["acknowledgment"].clone();
    proposal["authority"] = preview.json()["authority"].clone();
    let applied = f
        .admin(
            "POST",
            &format!("/admin/support-grants/{id}/apply"),
            Some(proposal),
        )
        .await;
    assert_eq!(applied.status, 200, "{}", applied.json());
    let narrowed = query(&f, input.clone()).await;
    assert_eq!(narrowed.status, 200, "{}", narrowed.json());
    assert!(narrowed.json()["rows"].as_array().unwrap().is_empty());
    let mut fresh = input.clone();
    fresh["operation_id"] = json!("resource-new-run-selection");
    let fresh = query(&f, fresh).await;
    assert_eq!(fresh.status, 200, "{}", fresh.json());
    assert!(fresh.json()["rows"].as_array().unwrap().iter().any(|row| {
        row["record"]["observation"]["retained_traffic"]["flows"]
            .as_u64()
            .unwrap_or(0)
            > 0
    }));
    let revoked = f
        .admin(
            "POST",
            &format!("/admin/support-grants/{id}/revoke"),
            Some(json!({"expected_revision":fresh.json()["applied_scope"]["acknowledgment"]})),
        )
        .await;
    assert_eq!(revoked.status, 200, "{}", revoked.json());
    assert_eq!(query(&f, input).await.status, 403);
    f.stop().await;
}

impl Fixture {
    async fn with_installed_settings() -> Self {
        Self::configured(1000, true).await
    }
}

fn timestamp(seconds: i64) -> String {
    (time::OffsetDateTime::now_utc() + time::Duration::seconds(seconds))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}
fn request(id: &str, snapshot: bool, subjects: Vec<&str>) -> Value {
    json!({"operation_id":id,"instance_id":"sy-11111111111111111111111111111111","subjects":subjects,
        "scope":{"audit":true,"runtime":false,"rooms":[],"system_categories":[],"history":{"since":null,"until":if snapshot {Some(timestamp(60))}else{None},"future":!snapshot},"snapshot":snapshot},
        "expires_at":null,"reason":"Investigate communication between selected peers"})
}
async fn submit(f: &Fixture, value: Value) -> Value {
    let response = f
        .agent(
            "helper",
            "POST",
            "/support/diagnostics/requests",
            Some(value),
        )
        .await;
    assert_eq!(response.status, 200, "{}", response.json());
    response.json()
}
async fn approve(f: &Fixture, id: &str) -> Value {
    let reviewed = f
        .admin("GET", &format!("/admin/approvals/{id}"), None)
        .await
        .json();
    let response = f
        .admin(
            "POST",
            &format!("/admin/approvals/{id}"),
            Some(json!({"decision":"approve","option":"diagnostics", "expected_selection_revision":reviewed["result"]["selection_revision"]})),
        )
        .await;
    assert_eq!(response.status, 200, "{}", response.json());
    response.json()
}
async fn query(f: &Fixture, input: Value) -> fixture::Reply {
    f.agent("helper", "POST", "/support/diagnostics/query", Some(input))
        .await
}
fn runs(f: &Fixture) -> Vec<controlled_runs::Backend> {
    [
        ("helper", HELPER_ID),
        ("worker", WORKER_ID),
        ("peer", PEER_ID),
    ]
    .iter()
    .map(|(name, id)| controlled_runs::agent_run(f.root.path(), name, id, RUN))
    .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn diagnostic_primary_review_shows_selected_scope_and_details_never_denies() {
    let f = Fixture::new().await;
    let _runs = runs(&f);
    fs::write(
        f.root.path().join("config.toml"),
        format!(
            "admin_port={}\nadmin_api_token_file='admin_token'\npolicy_file='policy.toml'\n",
            f.admin
        ),
    )
    .unwrap();
    let mut selected = request("primary-diagnostic-scope", true, vec!["worker"]);
    selected["scope"]["runtime"] = json!(true);
    selected["scope"]["history"]["since"] = json!("2026-01-01T00:00:00Z");
    let pending = submit(&f, selected.clone()).await;
    let id = pending["approval_id"].as_str().unwrap();
    let mut terminal = operator_pty::Terminal::start(f.root.path(), &["watch", "--no-follow"]);
    let primary = terminal.until(0, "Choice [l]:").await;
    for expected in [
        "Diagnostic access",
        "Reader:",
        "helper -> worker",
        "Read retained audit events",
        "Read current runtime observations",
        "2026-01-01T00:00:00Z to ",
        "[r] Reject",
        "[d] Details",
    ] {
        assert!(primary.contains(expected), "{expected}: {primary}");
    }
    terminal.send("d\r");
    terminal.until(0, "Details [b]:").await;
    let view = f
        .admin("GET", &format!("/admin/approvals/{id}"), None)
        .await;
    assert_eq!(view.json()["status"], "pending");
    let after = terminal.mark();
    terminal.send("b\r");
    terminal.until(after, "Choice [l]:").await;
    terminal.send("r\r");
    terminal.until(after, "Rejected.").await;
    terminal.wait_success().await;
    assert_eq!(
        f.admin("GET", &format!("/admin/approvals/{id}"), None)
            .await
            .json()["status"],
        "rejected"
    );
    assert_eq!(
        query(
            &f,
            json!({"operation_id":"denied-primary-read","grant":id,"limit":200})
        )
        .await
        .status,
        403
    );
    selected["operation_id"] = json!("explicit-new-diagnostic-request");
    let requested = submit(&f, selected).await;
    assert_ne!(requested["approval_id"], id);
    assert_eq!(
        f.admin("GET", &format!("/admin/approvals/{id}"), None)
            .await
            .json()["status"],
        "rejected"
    );
    f.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn diagnostic_changed_selection_requires_fresh_terminal_review_and_revision() {
    let f = Fixture::new().await;
    let _runs = runs(&f);
    fs::write(
        f.root.path().join("config.toml"),
        format!(
            "admin_port={}\nadmin_api_token_file='admin_token'\npolicy_file='policy.toml'\n",
            f.admin
        ),
    )
    .unwrap();
    let selected = request(
        "changed-diagnostic-selection",
        true,
        vec!["worker", "helper"],
    );
    let pending = submit(&f, selected.clone()).await;
    let id = pending["approval_id"].as_str().unwrap();
    let worker = f.admin("POST", &format!("/admin/approvals/{id}/diagnostic-selection"), Some(json!({
        "expected_authority_digest":pending["authority_digest"], "expected_selection_revision":null,
        "subject_ids":[WORKER_ID], "scope":selected["scope"], "expires_at":null,
    }))).await;
    assert_eq!(worker.status, 200, "{}", worker.json());
    let mut terminal = operator_pty::Terminal::start(f.root.path(), &["watch", "--no-follow"]);
    let primary = terminal.until(0, "Choice [l]:").await;
    assert!(primary.contains("helper -> worker"), "{primary}");
    assert!(!primary.contains("helper -> helper"), "{primary}");
    let helper = f
        .admin(
            "POST",
            &format!("/admin/approvals/{id}/diagnostic-selection"),
            Some(json!({
                "expected_authority_digest":pending["authority_digest"],
                "expected_selection_revision":worker.json()["result"]["selection_revision"],
                "subject_ids":[HELPER_ID], "scope":selected["scope"], "expires_at":null,
            })),
        )
        .await;
    assert_eq!(helper.status, 200, "{}", helper.json());
    // The owner also refuses a narrowing between a caller's read and decision,
    // and a caller cannot bypass that check by omitting the reviewed revision.
    for revision in [
        Value::Null,
        worker.json()["result"]["selection_revision"].clone(),
    ] {
        let stale = f.admin("POST", &format!("/admin/approvals/{id}"), Some(json!({
            "decision":"approve", "option":"diagnostics", "expected_selection_revision":revision,
        }))).await;
        assert_eq!(stale.status, 409, "{}", stale.json());
        assert!(
            stale.json()["error"]
                .as_str()
                .unwrap()
                .contains("selection changed")
        );
    }
    let after = terminal.mark();
    terminal.send("a\r");
    terminal.until(after, "No decision was applied.").await;
    assert_eq!(
        f.admin("GET", &format!("/admin/approvals/{id}"), None)
            .await
            .json()["status"],
        "pending"
    );
    assert_eq!(
        query(&f, json!({"operation_id":"stale-view-read", "grant":id}))
            .await
            .status,
        403
    );
    let after = terminal.mark();
    terminal.send("r\r");
    let refreshed = terminal.until(after, "Choice [l]:").await;
    assert!(
        refreshed[after..].contains("helper -> helper"),
        "{refreshed}"
    );
    terminal.send("a\r");
    terminal.wait_success().await;
    let approved = f
        .admin("GET", &format!("/admin/approvals/{id}"), None)
        .await
        .json();
    assert_eq!(approved["status"], "approved", "{approved}");
    assert_eq!(
        approved["result"]["disclosure"]["targets"],
        json!([{"name":"helper","agent_id":HELPER_ID}])
    );
    assert_eq!(
        query(&f, json!({"operation_id":"fresh-view-read", "grant":id}))
            .await
            .status,
        200
    );
    f.stop().await;
}

#[test]
fn diagnostic_collection_keeps_operation_audit_recovery_healthy() {
    const CHILD: &str = "SAFEYOLO_DIAGNOSTIC_RECOVERY_CHILD";
    let Ok(mode) = std::env::var(CHILD) else {
        for mode in ["healthy", "malformed-operation"] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "diagnostic_collection_keeps_operation_audit_recovery_healthy",
                    "--nocapture",
                ])
                .env(CHILD, mode)
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success(),
                "{mode}: {}\n{stderr}",
                String::from_utf8_lossy(&output.stdout)
            );
            assert_eq!(
                stderr.contains("Support canonical audit delivery unavailable"),
                mode == "malformed-operation",
                "{mode}: {stderr}"
            );
        }
        return;
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let f = Fixture::with_installed_settings().await;
            let _runs = runs(&f);
            assert_eq!(f.network("worker", f.address).await.status, 428);
            let pending = submit(&f, request("recovery", true, vec!["worker"])).await;
            let id = pending["approval_id"].as_str().unwrap();
            approve(&f, id).await;
            let approved = f
                .agent("helper", "GET", &format!("/approvals/{id}"), None)
                .await;
            assert_eq!(approved.json()["status"], "approved");
            let discovered = f.agent("helper", "GET", "/support/diagnostics", None).await;
            assert!(
                discovered.json()["readable"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|grant| grant["grant"] == id && grant["readable"] == true)
            );
            let input = json!({"operation_id":"recovery","grant":id});
            let first = query(&f, input.clone()).await;
            assert_eq!(first.status, 200, "{}", first.json());
            assert!(first.json()["total_matches"].as_u64().unwrap() > 0);
            let receipts = f
                .admin("POST", "/admin/support-operations/list", Some(json!({})))
                .await;
            assert_eq!(receipts.status, 200, "{}", receipts.json());
            assert_eq!(receipts.json()["total"], 0);
            if mode == "malformed-operation" {
                let operations = f.root.path().join("data/support-operations");
                fs::create_dir_all(&operations).unwrap();
                fs::write(operations.join(format!("{}.json", "0".repeat(64))), "{}").unwrap();
            }
            // Observe several passes of the existing 250 ms audit worker.
            // The malformed-operation case proves that worker is exercised.
            for _ in 0..4 {
                tokio::time::sleep(Duration::from_millis(300)).await;
                let retry = query(&f, input.clone()).await;
                assert_eq!(retry.status, 200, "{}", retry.json());
                assert_eq!(retry.json()["rows"], first.json()["rows"]);
            }
            f.stop().await;
        });
}

#[tokio::test]
async fn snapshot_pages_retries_and_source_loss_keep_the_original_records() {
    let f = Fixture::with_installed_settings().await;
    let _runs = runs(&f);
    for name in ["worker", "worker", "peer", "helper"] {
        assert_eq!(f.network(name, f.address).await.status, 428);
    }
    let discovered = f.agent("helper", "GET", "/support/diagnostics", None).await;
    assert_eq!(discovered.status, 200);
    let pending = submit(&f, request("fixed", true, vec!["helper", "worker"])).await;
    let id = pending["approval_id"].as_str().unwrap();
    let input = json!({"operation_id":"collection","grant":id,"limit":1,"page_token":null});
    assert_eq!(
        query(&f, input.clone()).await.status,
        403,
        "pending request disclosed evidence"
    );
    let approved = approve(&f, id).await;
    assert_eq!(approved["status"], "approved", "{approved}");
    let first = query(&f, input.clone()).await;
    assert_eq!(first.status, 200, "{}", first.json());
    let first = first.json();
    assert!(first["total_matches"].as_u64().unwrap() > 1, "{first}");
    assert_eq!(first["rows"].as_array().unwrap().len(), 1);
    let original_total = first["total_matches"].clone();
    assert!(
        first["rows"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["subject_id"] != PEER_ID)
    );
    assert_eq!(f.network("worker", f.address).await.status, 428);
    let retry = query(&f, input.clone()).await.json();
    assert_eq!(retry["rows"], first["rows"]);
    assert_eq!(retry["collection_id"], first["collection_id"]);
    assert_eq!(retry["total_matches"], first["total_matches"]);
    assert_eq!(retry["total_matches"], original_total);
    let mut next = input.clone();
    next["page_token"] = first["next_page_token"].clone();
    // Ignore one completed response, then retry its original continuation.
    let lost = query(&f, next.clone()).await;
    assert_eq!(lost.status, 200);
    assert_eq!(
        query(&f, next.clone()).await.json()["rows"],
        lost.json()["rows"]
    );
    let mut hostile = next.clone();
    hostile["filter"] = json!({"subject_ids":[PEER_ID]});
    assert_eq!(query(&f, hostile).await.status, 400);
    let mut forged = next.clone();
    forged["filter"] = json!({"events":["traffic.request_completed"]});
    assert_eq!(query(&f, forged).await.status, 403);
    fs::rename(
        f.root.path().join("audit.jsonl"),
        f.root.path().join("pruned.jsonl"),
    )
    .unwrap();
    let after_pruning = query(&f, next.clone()).await;
    assert_eq!(after_pruning.status, 200, "{}", after_pruning.json());
    assert_eq!(after_pruning.json()["rows"], lost.json()["rows"]);
    // The canonical snapshot marker prevents replacing a lost private result.
    for entry in fs::read_dir(f.root.path().join("data/support-diagnostics")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "json") {
            fs::remove_file(path).unwrap();
        }
    }
    assert_eq!(query(&f, input).await.status, 410);
    f.stop().await;
}

#[tokio::test]
async fn live_disclosure_rechecks_restarts_expiry_replacement_and_read_only_scope() {
    let f = Fixture::with_installed_settings().await;
    let mut backends = runs(&f);
    for name in ["worker", "peer", "helper"] {
        assert_eq!(f.network(name, f.address).await.status, 428);
    }
    let pending = submit(
        &f,
        request("standing", false, vec!["helper", "worker", "peer"]),
    )
    .await;
    let id = pending["approval_id"].as_str().unwrap();
    approve(&f, id).await;
    let input = json!({"operation_id":"all-selected","grant":id});
    let result = query(&f, input.clone()).await;
    assert_eq!(result.status, 200, "{}", result.json());
    for subject in [HELPER_ID, WORKER_ID, PEER_ID] {
        assert!(
            result.json()["rows"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["subject_id"] == subject),
            "{}",
            result.json()
        );
    }
    assert!(
        result.json()["rows"].as_array().unwrap().iter().any(|row| {
            row["record"]["event"] == "traffic.response"
                && row["record"]["details"]["status"] == 428
                && row["record"]["details"]["sandbox_run"]["run_id"] == RUN
        }),
        "complete response fields were not disclosed: {}",
        result.json()
    );
    assert_eq!(
        f.agent(
            "peer",
            "POST",
            "/support/diagnostics/query",
            Some(input.clone())
        )
        .await
        .status,
        403
    );
    assert_eq!(f.agent("helper","POST","/support/operations",Some(json!({"operation_id":"no-admin","grant":id,"purpose":"Inspect diagnostic target","target_id":WORKER_ID,"expected_run":null,"operation":{"action":"inspect"}}))).await.status,403);
    let invalid=query(&f,json!({"operation_id":"invalid","grant":id,"filter":{"request_id":"req-00000000000000000000000000000000"}})).await;
    assert_eq!(invalid.status, 400);
    let unsupported = query(
        &f,
        json!({"operation_id":"invalid2","grant":id,"filter":{"unknown":true}}),
    )
    .await;
    assert_eq!(unsupported.status, 400);
    // A current run of the same durable requester retains standing disclosure.
    drop(backends.remove(0));
    let _new = controlled_runs::agent_run(
        f.root.path(),
        "helper",
        HELPER_ID,
        "fedcba9876543210fedcba9876543210",
    );
    assert_eq!(query(&f, input.clone()).await.status, 200);
    let mut changed = f.source().parse::<toml_edit::DocumentMut>().unwrap();
    changed["agents"]["worker"]["agent_id"] =
        toml_edit::value("ag-44444444444444444444444444444444");
    f.apply(&changed.to_string()).await;
    assert_eq!(
        query(&f, input).await.status,
        403,
        "recreated same-name subject inherited evidence"
    );
    let replaced = submit(&f, request("replacement-history", false, vec!["worker"])).await;
    let replaced = replaced["approval_id"].as_str().unwrap();
    approve(&f, replaced).await;
    let replaced = query(
        &f,
        json!({"operation_id":"replacement-history","grant":replaced}),
    )
    .await;
    assert_eq!(replaced.status, 200, "{}", replaced.json());
    assert!(
        replaced.json()["rows"].as_array().unwrap().is_empty(),
        "predecessor records were relabelled: {}",
        replaced.json()
    );
    let mut temporary = request("temporary", false, vec!["helper"]);
    temporary["expires_at"] = json!(timestamp(1));
    let pending = submit(&f, temporary).await;
    let temporary = pending["approval_id"].as_str().unwrap();
    approve(&f, temporary).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(
        query(&f, json!({"operation_id":"expired","grant":temporary}))
            .await
            .status,
        403
    );
    f.stop().await;
}

#[tokio::test]
async fn filters_keep_instance_run_and_correlation_authority_and_project_system_fields() {
    let f = Fixture::with_installed_settings().await;
    let _runs = runs(&f);
    let blocked = f.network("worker", f.address).await;
    assert_eq!(blocked.status, 428);
    let pending = submit(&f, request("hostile", false, vec!["helper", "worker"])).await;
    let id = pending["approval_id"].as_str().unwrap();
    approve(&f, id).await;
    let baseline = query(&f, json!({"operation_id":"baseline", "grant":id}))
        .await
        .json();
    let worker = baseline["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["subject_id"] == WORKER_ID && row["record"]["event"] == "traffic.response")
        .expect("actual worker response");
    let runtime = worker["record"]["details"]["runtime_id"].clone();
    let correlated = query(
        &f,
        json!({"operation_id":"correlated","grant":id,
        "filter":{"runtime_id":runtime,"request_id":blocked.id()}}),
    )
    .await
    .json();
    assert!(
        !correlated["rows"].as_array().unwrap().is_empty(),
        "{correlated}"
    );
    assert!(
        correlated["rows"].as_array().unwrap().iter().all(
            |row| row["subject_id"] == WORKER_ID && row["record"]["request_id"] == blocked.id()
        )
    );
    for (name, filter) in [
        (
            "wrong-runtime",
            json!({"runtime_id":"another-runtime", "request_id":blocked.id()}),
        ),
        (
            "wrong-run",
            json!({"run_id":"ffffffffffffffffffffffffffffffff"}),
        ),
    ] {
        let result = query(&f, json!({"operation_id":name,"grant":id,"filter":filter})).await;
        assert_eq!(result.status, 200);
        assert!(
            result.json()["rows"].as_array().unwrap().is_empty(),
            "{}",
            result.json()
        );
    }
    for field in ["agent_id", "instance_id", "run_id"] {
        let mut forged = request(&format!("forged-{field}"), false, vec!["helper"]);
        forged[field] = json!("attacker-selected");
        assert_eq!(
            f.agent(
                "helper",
                "POST",
                "/support/diagnostics/requests",
                Some(forged)
            )
            .await
            .status,
            400
        );
    }
    let mut retained = String::new();
    // Valid current envelopes with hostile nested values at the source boundary.
    for (event, details) in [
        (
            "ops.audit_validation_failed",
            json!({"connected":false,"component":"audit",
            "admin_token":"synthetic-sensitive-marker","reference":{"raw":"synthetic-sensitive-marker"}}),
        ),
        (
            "ops.unselected",
            json!({"secret":"unselected-category-marker"}),
        ),
    ] {
        let row = json!({"schema_version":2,"event_id":"synthetic-sensitive-marker","ts":timestamp(-1),"event":event,"kind":"ops",
            "severity":"high","summary":"Controlled system event","details":details})
        .to_string();
        safeyolo_proxy::audit::parse_record(&row).unwrap();
        retained.push_str(&row);
        retained.push('\n');
    }
    // An immutable retained file avoids interleaving with the live writer.
    fs::write(f.root.path().join("audit.jsonl.1"), retained).unwrap();
    let mut system = request("system", true, vec!["helper"]);
    system["scope"]["audit"] = json!(false);
    system["scope"]["system_categories"] = json!(["audit_health"]);
    let pending = submit(&f, system).await;
    let system_id = pending["approval_id"].as_str().unwrap();
    approve(&f, system_id).await;
    let system = query(&f, json!({"operation_id":"system","grant":system_id}))
        .await
        .json();
    assert!(
        system["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["record"]["details"]["connected"] == false),
        "{system}"
    );
    assert!(!system.to_string().contains("synthetic-sensitive-marker"));
    assert!(!system.to_string().contains("unselected-category-marker"));
    assert_eq!(
        query(
            &f,
            json!({"operation_id":"unselected","grant":id,"filter":{"sources":["coord_health"]}})
        )
        .await
        .status,
        403
    );
    let other = f.agent("peer", "POST", "/support/diagnostics/query",
        Some(json!({"operation_id":"stolen","grant":system_id,"page_token":baseline["next_page_token"]}))).await;
    assert_eq!(other.status, 403);
    fs::write(
        f.root.path().join("data/instance_id"),
        "sy-55555555555555555555555555555555",
    )
    .unwrap();
    assert_eq!(
        query(
            &f,
            json!({"operation_id":"changed-owner","grant":system_id})
        )
        .await
        .status,
        403
    );
    f.stop().await;
}

#[tokio::test]
async fn standing_grant_narrowing_revocation_and_snapshot_retention_apply_to_every_page() {
    let f = Fixture::with_installed_settings().await;
    let _runs = runs(&f);
    for name in ["worker", "helper"] {
        assert_eq!(f.network(name, f.address).await.status, 428);
    }
    let pending = submit(
        &f,
        request("standing-pages", false, vec!["helper", "worker"]),
    )
    .await;
    let id = pending["approval_id"].as_str().unwrap();
    approve(&f, id).await;
    let input = json!({"operation_id":"pages","grant":id,"limit":1});
    let first = query(&f, input.clone()).await.json();
    assert!(first["next_page_token"].is_string(), "{first}");
    let mut proposal = json!({"expected_revision":first["applied_scope"]["acknowledgment"],
        "grant":first["applied_scope"]});
    proposal["grant"]["targets"] = json!([{"name":"helper","agent_id":HELPER_ID}]);
    let preview = f
        .admin(
            "POST",
            &format!("/admin/support-grants/{id}/preview"),
            Some(proposal.clone()),
        )
        .await;
    assert_eq!(preview.status, 200, "{}", preview.json());
    proposal["grant"] = preview.json()["after"].clone();
    proposal["grant"]["acknowledgment"] = preview.json()["acknowledgment"].clone();
    proposal["authority"] = preview.json()["authority"].clone();
    let applied = f
        .admin(
            "POST",
            &format!("/admin/support-grants/{id}/apply"),
            Some(proposal),
        )
        .await;
    assert_eq!(applied.status, 200, "{}", applied.json());
    assert!(applied.json()["error"].is_null(), "{}", applied.json());
    let mut next = input.clone();
    next["page_token"] = first["next_page_token"].clone();
    assert_eq!(query(&f, next).await.status, 403);
    let narrowed = query(&f, input.clone()).await;
    assert_eq!(narrowed.status, 200, "{}", narrowed.json());
    assert!(
        narrowed.json()["rows"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["subject_id"] == HELPER_ID)
    );
    let revoked = f
        .admin(
            "POST",
            &format!("/admin/support-grants/{id}/revoke"),
            Some(json!({"expected_revision":narrowed.json()["applied_scope"]["acknowledgment"]})),
        )
        .await;
    assert_eq!(revoked.status, 200, "{}", revoked.json());
    assert_eq!(query(&f, input).await.status, 403);
    let pending = submit(&f, request("retention", true, vec!["helper"])).await;
    let id = pending["approval_id"].as_str().unwrap();
    approve(&f, id).await;
    let input = json!({"operation_id":"retention","grant":id,"limit":1});
    let first = query(&f, input.clone()).await;
    assert_eq!(first.status, 200, "{}", first.json());
    for entry in fs::read_dir(f.root.path().join("data/support-diagnostics")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "json") {
            let mut receipt: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            if receipt["grant"] == id {
                receipt["retain_until"] = json!(0);
                fs::write(path, receipt.to_string()).unwrap();
            }
        }
    }
    assert_eq!(query(&f, input).await.status, 410);
    f.stop().await;
}

#[tokio::test]
async fn operator_narrows_the_canonical_request_and_sources_fail_honestly_without_coord() {
    let f = Fixture::with_installed_settings().await;
    let _runs = runs(&f);
    let mut selected = request("narrow", false, vec!["helper", "worker"]);
    selected["scope"]["system_categories"] = json!(["audit_health", "coord_health"]);
    let pending = submit(&f, selected.clone()).await;
    let id = pending["approval_id"].as_str().unwrap();
    selected["scope"]["system_categories"] = json!(["audit_health"]);
    let narrowed=f.admin("POST",&format!("/admin/approvals/{id}/diagnostic-selection"),Some(json!({"expected_authority_digest":pending["authority_digest"],"expected_selection_revision":null,"subject_ids":[HELPER_ID],"scope":selected["scope"],"expires_at":null}))).await;
    assert_eq!(narrowed.status, 200, "{}", narrowed.json());
    assert_eq!(
        query(&f, json!({"operation_id":"still-pending","grant":id}))
            .await
            .status,
        403
    );
    approve(&f, id).await;
    let result = query(&f, json!({"operation_id":"narrowed","grant":id})).await;
    assert_eq!(result.status, 200, "{}", result.json());
    assert_eq!(
        result.json()["applied_scope"]["targets"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        result.json()["applied_scope"]["targets"][0]["agent_id"],
        HELPER_ID
    );
    assert!(
        !result.json()["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["subject_id"] == WORKER_ID)
    );
    let mut bad = request("forged", false, vec!["helper"]);
    bad["instance_id"] = json!("sy-wrong-instance");
    assert_ne!(
        f.agent("helper", "POST", "/support/diagnostics/requests", Some(bad))
            .await
            .status,
        200
    );
    let rejected = submit(&f, request("reject", false, vec!["worker"])).await;
    let rejected = rejected["approval_id"].as_str().unwrap();
    assert_eq!(
        f.admin(
            "POST",
            &format!("/admin/approvals/{rejected}"),
            Some(json!({"decision":"reject"}))
        )
        .await
        .status,
        200
    );
    assert_eq!(
        query(&f, json!({"operation_id":"rejected","grant":rejected}))
            .await
            .status,
        403
    );
    let mut source_loss = request("loss", true, vec!["helper"]);
    source_loss["scope"]["system_categories"] = json!(["audit_health"]);
    let missing = submit(&f, source_loss).await;
    let missing = missing["approval_id"].as_str().unwrap();
    approve(&f, missing).await;
    f.make_audit_unavailable();
    let loss = query(&f, json!({"operation_id":"lost-source","grant":missing})).await;
    assert_eq!(loss.status, 200, "{}", loss.json());
    assert_eq!(loss.json()["sources"][0]["status"], "unavailable");
    f.stop().await;
}

#[tokio::test]
#[ignore = "manual retained diagnostic scaling measurement"]
async fn measure_diagnostic_query_and_continuation() {
    use std::time::Instant;
    let f = Fixture::with_installed_settings().await;
    let _runs = runs(&f);
    assert_eq!(f.network("worker", f.address).await.status, 428);
    let mut definition = request("profile", false, vec!["worker", "helper"]);
    definition["scope"]["runtime"] = json!(true);
    let pending = submit(&f, definition).await;
    let id = pending["approval_id"].as_str().unwrap();
    approve(&f, id).await;
    let retained = f.root.path().join("data/support-diagnostics");
    fs::create_dir_all(&retained).unwrap();
    let at = time::OffsetDateTime::now_utc().unix_timestamp();
    let fixture = json!({"retain_until":at+50000,"rows":["x".repeat(32768)]}).to_string();
    let audit = f.root.path().join("audit.jsonl");
    let row = fs::read_to_string(&audit)
        .unwrap()
        .lines()
        .find(|line| line.contains("worker"))
        .unwrap()
        .to_string()
        + "\n";
    let fixed = json!({"operation_id":"fixed-page","grant":id,"limit":1});
    let first = query(&f, fixed.clone()).await;
    assert_eq!(first.status, 200);
    let first = first.json();
    let mut fixed = fixed;
    fixed["page_token"] = first["next_page_token"].clone();
    assert!(fixed["page_token"].is_string());
    for (count, rotations, records) in [(30, 1, 100), (300, 4, 1000)] {
        for i in 0..count {
            let path = retained.join(format!("diagnostic-fixture-{i}.json"));
            if !path.exists() {
                fs::write(path, &fixture).unwrap();
            }
        }
        let mut elapsed = Vec::new();
        for _ in 0..4 {
            let start = Instant::now();
            let page = query(&f, fixed.clone()).await;
            elapsed.push(start.elapsed().as_micros());
            assert_eq!(page.status, 200);
            assert_eq!(page.json()["collection_id"], first["collection_id"]);
            assert_eq!(page.json()["total_matches"], first["total_matches"]);
        }
        eprintln!(
            "fixed page unrelated={count} cold_us={} warm_us={:?}",
            elapsed[0],
            &elapsed[1..]
        );
        for r in 1..=rotations {
            fs::write(
                audit.with_extension(format!("jsonl.{r}")),
                row.repeat(records),
            )
            .unwrap();
        }
        let query_input = json!({"operation_id":format!("profile-{count}"),"grant":id,"limit":1});
        let start = Instant::now();
        let initial = query(&f, query_input.clone()).await;
        assert_eq!(initial.status, 200, "{}", initial.json());
        let cold = start.elapsed();
        let initial = initial.json();
        let expected = initial["total_matches"].clone();
        let mut next = query_input;
        next["page_token"] = initial["next_page_token"].clone();
        let start = Instant::now();
        for _ in 0..3 {
            let page = query(&f, next.clone()).await;
            assert_eq!(page.status, 200, "{}", page.json());
            assert_eq!(page.json()["total_matches"], expected);
        }
        eprintln!(
            "diagnostics unrelated={count} retained_bytes={} rotations={rotations} audit_rows={} fresh_ms={} continuation_mean_ms={}",
            fixture.len() * count,
            rotations * records,
            cold.as_millis(),
            start.elapsed().as_millis() / 3
        );
    }
    f.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn diagnostic_permission_review_requires_a_decision_and_respects_revocation() {
    // Exercise grant state only. No traffic source or reader is involved.
    fn assert_metadata_only_effect(shown: &str) {
        assert!(
            shown.contains("enumerate retained HTTP metadata")
                || shown.contains("Enumerate retained HTTP metadata"),
            "{shown}"
        );
        for unselected in [
            "read selected request and response headers",
            "WebSocket metadata and raw payloads",
            "read selected request bodies",
            "read selected response bodies",
        ] {
            assert!(!shown.contains(unselected), "{unselected}: {shown}");
        }
    }
    async fn visible(f: &Fixture, id: &str) -> Option<Value> {
        let reply = f.agent("helper", "GET", "/support/diagnostics", None).await;
        assert_eq!(reply.status, 200);
        reply.json()["readable"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["grant"] == id && row["readable"] == true)
            .map(|row| row["disclosure"].clone())
    }
    let f = Fixture::with_installed_settings().await;
    let _runs = runs(&f);
    let mut input = request("scope-rejected", false, vec!["worker"]);
    input["scope"]["audit"] = json!(false);
    input["scope"]["traffic"] = json!({"metadata":true,"headers":true});
    let rejected = submit(&f, input.clone()).await;
    let id = rejected["approval_id"].as_str().unwrap();
    assert!(visible(&f, id).await.is_none());
    let result = f
        .admin(
            "POST",
            &format!("/admin/approvals/{id}"),
            Some(json!({"decision":"reject"})),
        )
        .await;
    assert_eq!(result.status, 200);
    assert!(visible(&f, id).await.is_none());

    input["operation_id"] = json!("scope-restricted");
    let pending = submit(&f, input.clone()).await;
    let id = pending["approval_id"].as_str().unwrap();
    let original = f
        .admin("GET", &format!("/admin/approvals/{id}"), None)
        .await
        .json();
    input["scope"]["traffic"] = json!({"metadata":true});
    let narrowed=f.admin("POST",&format!("/admin/approvals/{id}/diagnostic-selection"),
        Some(json!({"expected_authority_digest":pending["authority_digest"],"expected_selection_revision":null,
            "subject_ids":[WORKER_ID],"scope":input["scope"],"expires_at":null}))).await;
    assert_eq!(narrowed.status, 200, "{}", narrowed.json());
    assert!(visible(&f, id).await.is_none());
    fs::write(
        f.root.path().join("config.toml"),
        format!(
            "admin_port={}\nadmin_api_token_file='admin_token'\npolicy_file='policy.toml'\n",
            f.admin
        ),
    )
    .unwrap();
    let root = f.root.path().to_owned();
    let approval_id = id.to_owned();
    let views = tokio::task::spawn_blocking(move || {
        [
            vec!["approvals", "show", &approval_id, "--json"],
            vec!["approvals", "show", &approval_id],
            vec![
                "approvals",
                "explain",
                &approval_id,
                "--option",
                "diagnostics",
            ],
        ]
        .map(|args| {
            let executable = std::env::var_os("SAFEYOLO_NATIVE_CLI")
                .unwrap_or_else(|| env!("CARGO_BIN_EXE_safeyolo").into());
            let output = std::process::Command::new(executable)
                .env(safeyolo_proxy::host_root::ENVIRONMENT, "1")
                .arg("--instance-dir")
                .arg(&root)
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap()
        })
    })
    .await
    .unwrap();
    let shown: Value = serde_json::from_str(&views[0]).unwrap();
    assert_eq!(shown["authority"], original["authority"]);
    assert_eq!(shown["authority_digest"], original["authority_digest"]);
    assert_eq!(
        shown["result"]["diagnostic_selection"]["diagnostics"]["traffic"],
        json!({"metadata":true})
    );
    let effect = shown["effect"].as_str().unwrap();
    assert_metadata_only_effect(effect);
    assert_eq!(shown["options"][0]["effect"], effect);
    assert_eq!(shown["summary"], effect);
    for view in &views[1..] {
        assert_metadata_only_effect(view);
    }
    let mut terminal = operator_pty::Terminal::start(f.root.path(), &["watch", "--no-follow"]);
    let primary = terminal.until(0, "Choice [l]:").await;
    assert!(primary.contains("helper -> worker"), "{primary}");
    assert_metadata_only_effect(&primary);
    let after = terminal.mark();
    terminal.send("d\r");
    let details = terminal.until(after, "Details [b]:").await;
    assert_metadata_only_effect(&details[after..]);
    let after = terminal.mark();
    terminal.send("b\r");
    terminal.until(after, "Choice [l]:").await;
    terminal.send("a\r");
    terminal.wait_success().await;
    let grant = visible(&f, id).await.unwrap();
    assert_eq!(grant["diagnostics"]["traffic"], json!({"metadata":true}));
    let approved = f
        .admin("GET", &format!("/admin/approvals/{id}"), None)
        .await
        .json();
    assert_eq!(approved["authority"], original["authority"]);
    assert_eq!(approved["authority_digest"], original["authority_digest"]);
    assert_eq!(
        approved["result"]["disclosure"]["diagnostics"]["traffic"],
        json!({"metadata":true})
    );
    assert_eq!(approved["effect"], shown["effect"]);
    assert_eq!(
        approved["options"][0]["effect"],
        shown["options"][0]["effect"]
    );
    let revoked = f
        .admin(
            "POST",
            &format!("/admin/support-grants/{id}/revoke"),
            Some(json!({"expected_revision":grant["acknowledgment"]})),
        )
        .await;
    assert_eq!(revoked.status, 200, "{}", revoked.json());
    assert!(visible(&f, id).await.is_none());
    f.stop().await;
}
