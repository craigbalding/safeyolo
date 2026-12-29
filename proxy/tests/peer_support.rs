//! Real Agent/Admin HTTP boundaries with controlled ingress-run records.
//! Installed backend execution and model-led diagnosis require separate proof.
#![cfg(target_os = "linux")]

use serde_json::{Value, json};
use std::{
    fs,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    time::Duration,
};

#[path = "support/controlled_runs.rs"]
mod controlled_runs;
#[path = "support/runsc_cmdline.rs"]
mod runsc_cmdline;
#[allow(dead_code)]
#[path = "support/owned_run.rs"]
mod owned_run;
#[allow(dead_code)]
#[path = "support/shared_approvals.rs"]
mod shared_approval_fixture;
mod test_owned_endpoint;
use controlled_runs::Backend;
use shared_approval_fixture::*;

#[path = "peer_support/audit.rs"]
mod audit_delivery;

const INSTANCE: &str = "sy-11111111111111111111111111111111";
const RUN: &str = "0123456789abcdef0123456789abcdef";

fn support_run(fixture: &Fixture, generation: &str) -> Backend {
    agent_run(fixture, "helper", HELPER_ID, generation)
}

fn agent_run(fixture: &Fixture, name: &str, agent_id: &str, generation: &str) -> Backend {
    controlled_runs::agent_run(fixture.root.path(), name, agent_id, generation)
}

#[test]
fn guest_command_rechecks_the_target_after_waiting_for_control() {
    // The controlled adapter uses PATH and OwnedRun's process environment.
    // Isolate those settings from other tests in the ordinary parallel runner.
    if std::env::var_os("SAFEYOLO_PEER_COMMAND_TEST_CHILD").is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "guest_command_rechecks_the_target_after_waiting_for_control",
                "--nocapture",
            ])
            .env("SAFEYOLO_PEER_COMMAND_TEST_CHILD", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(check_guest_command_after_control());
}

async fn check_guest_command_after_control() {
    let original_path = std::env::var_os("PATH").unwrap();
    for change in ["rebind", "narrow", "source-run", "audit-final"] {
        let f = fixture().await;
        let _support = support_run(&f, RUN);
        fs::create_dir(f.root.path().join("bin")).unwrap();
        let _target = owned_run::OwnedRun::start_agent(f.root.path(), "worker");
        let directory = f.root.path().join("agents/worker");
        let runtime_path = directory.join("runtime.json");
        let mut runtime: Value = serde_json::from_slice(&fs::read(&runtime_path).unwrap()).unwrap();
        runtime["agent_id"] = json!(WORKER_ID);
        fs::write(&runtime_path, runtime.to_string()).unwrap();
        let generation = runtime["run_id"].as_str().unwrap();
        fs::write(
            directory.join("config-share/host-launch-context.json"),
            json!({"agent_id":WORKER_ID,"generation":generation}).to_string(),
        )
        .unwrap();
        let root = f.root.path().display();
        owned_run::install_runtime(
            f.root.path(),
            &format!(
                r#"#!/bin/sh
for arg in "$@"; do
    if [ "$arg" = state ]; then
        count=$(cat '{root}/state-count' 2>/dev/null || printf 0)
        count=$((count + 1))
        printf '%s' "$count" > '{root}/state-count'
        if [ "$count" -eq 2 ]; then
            touch '{root}/waiting-for-control'
            flock '{root}/control.lock' true
        fi
        printf '%s\n' '{{"id":"safeyolo-{generation}","status":"running"}}'
        exit 0
    fi
done
printf 'effect\n' >> '{root}/command-effect'
printf 'controlled command completed\n'
"#
            ),
        );
        let paths =
            std::iter::once(f.root.path().join("bin")).chain(std::env::split_paths(&original_path));
        unsafe {
            std::env::set_var("PATH", std::env::join_paths(paths).unwrap());
        }
        let mut selected = proposal();
        selected["grant"]["guest_admin"] = json!(true);
        let applied = grant(&f, selected).await;
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(f.root.path().join("control.lock"))
            .unwrap();
        assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
        let mut input = inspect("command-after-control");
        input["expected_run"] = json!(generation);
        input["operation"] =
            json!({"action":"guest_command","command":"printf authorized","timeout_seconds":3});
        let response = {
            let pending = f.agent("helper", "POST", "/support/operations", Some(input.clone()));
            tokio::pin!(pending);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while !f.root.path().join("waiting-for-control").exists() {
                tokio::select! {
                    response = &mut pending => panic!("command did not wait for control: {}", response.json()),
                    () = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "command did not reach control wait"
                );
            }
            let _replacement = if change == "audit-final" {
                f.make_audit_unavailable();
                None
            } else if change == "source-run" {
                Some(support_run(&f, "fedcba9876543210fedcba9876543210"))
            } else {
                if change == "rebind" {
                    f.apply(&f.source().replace("[agents.worker]", "[agents.rebound]"))
                        .await;
                }
                let mut next =
                    json!({"expected_revision":applied["revision"],"grant":applied["after"]});
                if change == "rebind" {
                    next["grant"]["targets"][0]["name"] = json!("rebound");
                } else {
                    next["grant"]["guest_admin"] = json!(false);
                }
                next["grant"]["acknowledgment"] = Value::Null;
                grant(&f, next).await;
                None
            };
            drop(lock);
            pending.await
        };
        assert_eq!(response.status, 200, "{}", response.json());
        if change == "audit-final" {
            let saved = response.json();
            assert_eq!(saved["state"], "completed", "{saved}");
            assert!(saved["audit_status"].is_string(), "{saved}");
            let original = fs::read(f.root.path().join("agents/worker/runtime.json")).unwrap();
            let retry = f
                .agent("helper", "POST", "/support/operations", Some(input.clone()))
                .await
                .json();
            assert_eq!(
                retry, saved,
                "an identical-ID retry must retain the missing final audit obligation"
            );
            assert_eq!(
                fs::read_to_string(f.root.path().join("command-effect")).unwrap(),
                "effect\n"
            );
            fs::remove_file(f.root.path().join("audit.jsonl")).unwrap();
            let recovered = f
                .agent("helper", "POST", "/support/operations", Some(input))
                .await
                .json();
            assert_eq!(recovered["state"], "completed");
            assert_eq!(recovered["audit_event_id"], saved["audit_event_id"]);
            assert!(recovered["audit_status"].is_null());
            assert_eq!(
                fs::read_to_string(f.root.path().join("command-effect")).unwrap(),
                "effect\n"
            );
            assert_eq!(
                fs::read(f.root.path().join("agents/worker/runtime.json")).unwrap(),
                original
            );
            let audit = fs::read_to_string(f.root.path().join("audit.jsonl")).unwrap();
            assert!(!audit.contains("printf authorized"));
            let events = audit
                .lines()
                .map(|line| serde_json::from_str::<Value>(line).unwrap())
                .filter(|event| event["event_id"] == saved["audit_event_id"])
                .collect::<Vec<_>>();
            assert_eq!(events.len(), 1);
            assert_eq!(events[0]["details"]["state"], "completed");
            f.stop().await;
            continue;
        }
        assert_eq!(
            response.json()["state"],
            "refused",
            "{change}: {}",
            response.json()
        );
        assert_eq!(
            fs::read(&runtime_path).unwrap(),
            runtime.to_string().as_bytes()
        );
        assert!(
            !f.root.path().join("command-effect").exists(),
            "{change}: stale command ran"
        );
        assert!(!f.root.path().join("agents/rebound/runtime.json").exists());
        f.stop().await;
    }
}

#[tokio::test]
async fn guest_probe_rechecks_grant_and_run_after_waiting_for_the_launch_lock() {
    for change in [
        "revoke",
        "narrow",
        "expire",
        "source-run",
        "target-run",
        "rebind",
    ] {
        let f = fixture().await;
        let _support = support_run(&f, RUN);
        let _target = agent_run(&f, "worker", WORKER_ID, RUN);
        let mut selected = proposal();
        selected["grant"]["guest_admin"] = json!(true);
        if change == "expire" {
            selected["grant"]["expires_at"] = json!(
                (time::OffsetDateTime::now_utc() + time::Duration::seconds(2))
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap()
            );
        }
        let applied = grant(&f, selected).await;
        let directory = f.root.path().join("agents/worker");
        fs::create_dir(directory.join("home")).unwrap();
        fs::write(directory.join("config-share/safeyolo-guest"), b"fixture").unwrap();
        let path = directory.join("home/.safeyolo-command-supervisor.json");
        let mut original = json!({"schema_version":1,"name":"worker","generation":RUN,
            "supervision_id":"launch-original","command":"exec worker","state":"failed",
            "runtime_owner":"guest-pid1","command_pid":null,"command_start_token":null});
        fs::write(&path, original.to_string()).unwrap();
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(directory.join("current-launch.lock"))
            .unwrap();
        assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
        let mut input = inspect("probe-after-lock");
        input["expected_run"] = json!(RUN);
        input["operation"] = json!({"action":"guest_probe","timeout_seconds":3});
        let response = {
            let pending = f.agent("helper", "POST", "/support/operations", Some(input));
            tokio::pin!(pending);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                tokio::select! {
                    response = &mut pending => panic!("probe escaped held launch lock: {}", response.json()),
                    () = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
                let receipt = f
                    .agent(
                        "helper",
                        "GET",
                        "/support/operations/probe-after-lock",
                        None,
                    )
                    .await;
                if receipt.status == 200 && receipt.json()["execution_started"] == true {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "probe did not reach the launch lock"
                );
            }
            let _replacement = if change == "revoke" {
                assert_eq!(
                    f.admin(
                        "POST",
                        "/admin/support-grants/incident/revoke",
                        Some(json!({"expected_revision":applied["revision"]}))
                    )
                    .await
                    .status,
                    200
                );
                None
            } else if matches!(change, "rebind" | "narrow") {
                if change == "rebind" {
                    f.apply(&f.source().replace("[agents.worker]", "[agents.rebound]"))
                        .await;
                }
                let mut next =
                    json!({"expected_revision":applied["revision"],"grant":applied["after"]});
                if change == "rebind" {
                    next["grant"]["targets"][0]["name"] = json!("rebound");
                } else {
                    next["grant"]["guest_admin"] = json!(false);
                }
                next["grant"]["acknowledgment"] = Value::Null;
                grant(&f, next).await;
                None
            } else if change == "source-run" {
                Some(support_run(&f, "fedcba9876543210fedcba9876543210"))
            } else if change == "expire" {
                tokio::time::sleep(Duration::from_secs(2)).await;
                None
            } else {
                let next = "fedcba9876543210fedcba9876543210";
                let replacement = agent_run(&f, "worker", WORKER_ID, next);
                original["generation"] = json!(next);
                fs::write(&path, original.to_string()).unwrap();
                Some(replacement)
            };
            drop(lock);
            pending.await
        };
        assert_eq!(response.status, 200, "{}", response.json());
        // The operation was admitted, but cannot publish after authority changed.
        assert_ne!(
            response.json()["state"],
            "completed",
            "{change}: {}",
            response.json()
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap(),
            original,
            "{change}"
        );
        assert!(
            !directory
                .join("config-share/command-supervisor-enabled")
                .exists()
        );
        assert!(!f.root.path().join("agents/rebound/home").exists());
        f.stop().await;
    }
}

async fn fixture() -> Fixture {
    let fixture = Fixture::new().await;
    fs::write(
        fixture.root.path().join("config.toml"),
        "policy_file='policy.toml'\n",
    )
    .unwrap();
    fs::write(fixture.root.path().join("data/instance_id"), INSTANCE).unwrap();
    fixture
}

fn proposal() -> Value {
    json!({"expected_revision":null,"grant":{
        "instance_id":INSTANCE,"support":{"name":"helper","agent_id":HELPER_ID},
        "targets":[{"name":"worker","agent_id":WORKER_ID}],
        "guest_admin":false,"guest_logs":[],"lifecycle":[],"expires_at":null,"acknowledgment":null}})
}

async fn grant(fixture: &Fixture, mut input: Value) -> Value {
    let preview = fixture
        .admin(
            "POST",
            "/admin/support-grants/incident/preview",
            Some(input.clone()),
        )
        .await;
    assert_eq!(preview.status, 200, "{}", preview.json());
    input["grant"] = preview.json()["after"].clone();
    input["grant"]["acknowledgment"] = preview.json()["acknowledgment"].clone();
    input["authority"] = preview.json()["authority"].clone();
    let applied = fixture
        .admin("POST", "/admin/support-grants/incident/apply", Some(input))
        .await;
    assert_eq!(applied.status, 200, "{}", applied.json());
    applied.json()
}

fn inspect(id: &str) -> Value {
    json!({"purpose":"Inspect target support state","operation_id":id,"grant":"incident","target_id":WORKER_ID,"expected_run":null,"operation":{"action":"inspect"}})
}

#[tokio::test]
async fn apply_recomputes_paths_even_when_a_modified_report_has_a_valid_digest() {
    fn canonical(value: &Value) -> Value {
        match value {
            Value::Object(fields) => Value::Object(
                fields
                    .iter()
                    .collect::<std::collections::BTreeMap<_, _>>()
                    .into_iter()
                    .map(|(key, value)| (key.clone(), canonical(value)))
                    .collect(),
            ),
            Value::Array(values) => Value::Array(values.iter().map(canonical).collect()),
            _ => value.clone(),
        }
    }
    let f = fixture().await;
    let mut input = proposal();
    let preview = f
        .admin(
            "POST",
            "/admin/support-grants/incident/preview",
            Some(input.clone()),
        )
        .await
        .json();
    input["grant"] = preview["after"].clone();
    input["grant"]["acknowledgment"] = preview["acknowledgment"].clone();
    input["authority"] = preview["authority"].clone();
    let considered = &mut input["authority"]["considered"];
    considered["summary"] = json!("fabricated decision context");
    considered["report_id"] = json!("");
    let bytes = serde_json::to_vec(&canonical(considered)).unwrap();
    considered["report_id"] = json!(
        ring::digest::digest(&ring::digest::SHA256, &bytes)
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    let applied = f
        .admin("POST", "/admin/support-grants/incident/apply", Some(input))
        .await;
    assert_eq!(applied.status, 409, "{}", applied.json());
    assert_ne!(
        applied.json()["authority"]["considered"]["summary"],
        "fabricated decision context"
    );
    assert!(!f.source().contains("[support_grants.incident]"));
    f.stop().await;
}

#[tokio::test]
async fn partial_authority_report_remains_an_operator_choice() {
    let f = fixture().await;
    let mut input = proposal();
    input["grant"]["guest_logs"] = json!(
        (0..600)
            .map(|index| format!("/var/log/{index}-{}.log", "x".repeat(60)))
            .collect::<Vec<_>>()
    );
    let applied = grant(&f, input).await;
    let report = &applied["authority"]["considered"];
    assert!(report["added"].is_null());
    assert!(report["removed"].is_null());
    assert!(
        report["unresolved_frontier"]
            .as_array()
            .unwrap()
            .iter()
            .any(|gap| gap.as_str().unwrap().contains("budget"))
    );
    assert_eq!(
        applied["after"]["guest_logs"].as_array().unwrap().len(),
        600
    );
    assert!(!f.root.path().join("data/support-operations").exists());
    f.stop().await;
}

#[tokio::test]
async fn standing_preview_survives_route_initialization_and_runtime_unavailability() {
    let f = fixture().await;
    let backend = support_run(&f, RUN);
    let mut input = proposal();
    let preview = f
        .admin(
            "POST",
            "/admin/support-grants/incident/preview",
            Some(input.clone()),
        )
        .await
        .json();
    assert!(
        preview["authority"]["considered"]["snapshots"][0]["bindings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|binding| binding["execution"]
                .as_str()
                .unwrap()
                .starts_with("current_host_run"))
    );
    safeyolo_proxy::coord_rooms::bootstrap(f.root.path()).unwrap();
    drop(backend);
    input["grant"] = preview["after"].clone();
    input["grant"]["acknowledgment"] = preview["acknowledgment"].clone();
    input["authority"] = preview["authority"].clone();
    let applied = f
        .admin("POST", "/admin/support-grants/incident/apply", Some(input))
        .await;
    assert_eq!(applied.status, 200, "{}", applied.json());
    assert_eq!(
        applied.json()["authority"]["considered"]["report_id"],
        preview["authority"]["considered"]["report_id"]
    );
    let report = f
        .admin(
            "POST",
            "/admin/support-grants/incident/report",
            Some(json!({})),
        )
        .await
        .json();
    assert!(
        report["authority"]["considered"]["snapshots"][0]["bindings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|binding| binding["execution"]
                .as_str()
                .unwrap()
                .contains("no_verified_live_run"))
    );
    assert_eq!(
        report["authority"]["considered"]["snapshots"][0]["configured_destinations"],
        json!([])
    );
    f.stop().await;
}

#[tokio::test]
async fn local_metadata_requires_explicit_current_reader_and_never_executes() {
    let f = fixture().await;
    let _run = support_run(&f, RUN);
    let path = "/support/authority/metadata";
    assert_eq!(
        f.agent("helper", "POST", path, Some(json!({})))
            .await
            .status,
        403
    );
    let saved = f.source();
    let candidate = format!(
        "{saved}\n[[authority_readers]]\ninstance_id='{INSTANCE}'\nagent_id='{HELPER_ID}'\nall_agents=false\nagent_ids=['{WORKER_ID}']\n"
    );
    fs::write(f.root.path().join("policy.toml"), &candidate).unwrap();
    assert_eq!(
        f.agent("helper", "POST", path, Some(json!({})))
            .await
            .status,
        403
    );
    f.apply(&candidate).await;
    let source = fs::read(f.root.path().join("policy.toml")).unwrap();
    let read = f.agent("helper", "POST", path, Some(json!({}))).await;
    assert_eq!(read.status, 200, "{}", read.json());
    assert_eq!(
        read.json()["snapshot"]["bindings"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        read.json()["snapshot"]["bindings"][0]["principal"]["agent_id"],
        WORKER_ID
    );
    assert_eq!(fs::read(f.root.path().join("policy.toml")).unwrap(), source);
    fs::write(f.root.path().join("policy.toml"), &saved).unwrap();
    assert_eq!(
        f.agent("helper", "POST", path, Some(json!({})))
            .await
            .status,
        200
    );
    f.apply(&saved).await;
    assert_eq!(
        f.agent("helper", "POST", path, Some(json!({})))
            .await
            .status,
        403
    );
    assert!(!f.root.path().join("data/support-operations").exists());
    f.stop().await;
}

fn lock_target_setup(fixture: &Fixture) -> fs::File {
    let target = fixture.root.path().join("agents/worker");
    fs::create_dir_all(&target).unwrap();
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(target.join("host-setup.lock"))
        .unwrap();
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
    lock
}

#[test]
fn support_reads_keep_active_authority_without_saved_source() {
    if std::env::var_os("SAFEYOLO_SUPPORT_POLICY_TEST_CHILD").is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "support_reads_keep_active_authority_without_saved_source",
                "--nocapture",
            ])
            .env("SAFEYOLO_SUPPORT_POLICY_TEST_CHILD", "1")
            // Unoptimized instrumented accounting builds exceed the 2 MiB default test thread stack.
            .env("RUST_MIN_STACK", "8388608")
            .output()
            .unwrap();
        print!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(Box::pin(check_support_reads_without_saved_source()));
}

async fn check_support_reads_without_saved_source() {
    // The existing #2098 instrumented build can also run this exact target.
    // Setup must produce known read and compile events before zero-read phases.
    let accounting = std::env::var_os("SAFEYOLO_POLICY_ACCOUNTING_LOG");
    for diagnostic in [false, true] {
        let f = fixture().await;
        let _support = support_run(&f, RUN);
        if accounting.is_some() {
            // This test runs alone in its child process.
            unsafe {
                std::env::set_var(
                    "SAFEYOLO_POLICY_ACCOUNTING_SOURCE",
                    f.root.path().join("policy.toml"),
                );
            }
        }
        let mut selected = proposal();
        if diagnostic {
            selected["grant"]["diagnostics"] = json!({"audit":false,"runtime":true,
                "rooms":[],"system_categories":[],"snapshot":false,
                "history":{"since":null,"until":null,"future":true}});
        }
        grant(&f, selected).await;
        let source = format!(
            "{}\n[[authority_readers]]\ninstance_id='{INSTANCE}'\nagent_id='{HELPER_ID}'\nall_agents=true\nagent_ids=[]\n",
            f.source()
        );
        f.apply(&source).await;
        if !diagnostic {
            let result = f
                .agent(
                    "helper",
                    "POST",
                    "/support/operations",
                    Some(inspect("active-read")),
                )
                .await;
            assert_eq!(result.status, 200, "{}", result.json());
            assert_eq!(result.json()["state"], "completed", "{}", result.json());
        }
        for phase in ["active", "rejected", "missing"] {
            if phase == "rejected" {
                // This invalid removal cannot replace the last working generation.
                fs::write(f.root.path().join("policy.toml"), "support_grants = [").unwrap();
                assert_eq!(
                    f.admin(
                        "PUT",
                        "/admin/policy/baseline",
                        Some(json!({"source":"support_grants = ["}))
                    )
                    .await
                    .status,
                    400
                );
            } else if phase == "missing" {
                fs::remove_file(f.root.path().join("policy.toml")).unwrap();
            }
            let before = accounting
                .as_ref()
                .map(|path| fs::read_to_string(path).unwrap());
            if let Some(before) = &before {
                for kind in ["read", "parse", "compile"] {
                    assert!(
                        before
                            .lines()
                            .any(|line| line.split('\t').nth(2) == Some(kind)),
                        "missing known {kind} control"
                    );
                }
            }
            for _ in 0..3 {
                for path in ["/support/grants", "/support/diagnostics"] {
                    let result = f.agent("helper", "GET", path, None).await;
                    assert_eq!(result.status, 200, "{phase}: {}", result.json());
                }
                assert_eq!(
                    f.admin("GET", "/admin/support-grants", None).await.status,
                    200
                );
                let metadata = f
                    .agent(
                        "helper",
                        "POST",
                        "/support/authority/metadata",
                        Some(json!({})),
                    )
                    .await;
                assert_eq!(metadata.status, 200, "{phase}: {}", metadata.json());
                if diagnostic {
                    let result = f
                        .agent(
                            "helper",
                            "POST",
                            "/support/diagnostics/query",
                            Some(json!({"operation_id":"active-read","grant":"incident"})),
                        )
                        .await;
                    assert_eq!(result.status, 200, "{phase}: {}", result.json());
                } else {
                    let result = f
                        .agent("helper", "GET", "/support/operations/active-read", None)
                        .await;
                    assert_eq!(result.status, 200, "{phase}: {}", result.json());
                    let detail = f
                        .admin(
                            "POST",
                            "/admin/support-operations/read",
                            Some(json!({"operation_id":"active-read","current":true})),
                        )
                        .await;
                    assert_eq!(detail.status, 200, "{phase}: {}", detail.json());
                    assert_ne!(
                        detail.json()["current_target"]["availability"],
                        "unavailable"
                    );
                }
            }
            if let (Some(path), Some(before)) = (&accounting, before) {
                let after = fs::read_to_string(path).unwrap();
                assert!(after.starts_with(&before));
                let events: Vec<_> = after[before.len()..]
                    .lines()
                    .filter(|line| {
                        matches!(line.split('\t').nth(2), Some("read" | "parse" | "compile"))
                    })
                    .collect();
                assert!(
                    events.is_empty(),
                    "{phase}: authorization policy I/O or compilation: {events:?}"
                );
                println!(
                    "support authorization: diagnostics={diagnostic}, phase={phase}, \
                     read=0, parse=0, compile=0; positive read/parse/compile controls passed"
                );
            }
        }
        f.stop().await;
    }
}

#[tokio::test]
async fn standing_inspection_is_target_scoped_and_receipts_never_replay() {
    let f = fixture().await;
    let backend = support_run(&f, RUN);
    let applied = grant(&f, proposal()).await;
    assert_eq!(applied["lifetime"], "standing");
    let discovered = f.agent("helper", "GET", "/support/grants", None).await;
    assert_eq!(discovered.status, 200, "{}", discovered.json());
    assert_eq!(discovered.json()["instance_id"], INSTANCE);
    assert_eq!(discovered.json()["grants"].as_array().unwrap().len(), 1);
    // This fixture has no Coord room, NATS client or participating target.
    let input = inspect("diagnose-1");
    let purpose = input["purpose"].clone();
    let mut missing_purpose = input.clone();
    missing_purpose.as_object_mut().unwrap().remove("purpose");
    let invalid = f
        .agent(
            "helper",
            "POST",
            "/support/operations",
            Some(missing_purpose),
        )
        .await;
    assert_eq!(invalid.status, 400);
    assert!(
        invalid.json()["error"]
            .as_str()
            .unwrap()
            .contains("purpose")
    );
    for purpose in [
        json!(""),
        json!("   "),
        json!("x".repeat(501)),
        json!("Inspect\ntarget"),
        json!("Inspect\ttarget"),
        Value::Null,
        json!(1),
    ] {
        let mut invalid = input.clone();
        invalid["purpose"] = purpose;
        let refused = f
            .agent("helper", "POST", "/support/operations", Some(invalid))
            .await;
        assert_eq!(refused.status, 400, "{}", refused.json());
        assert!(
            refused.json()["error"]
                .as_str()
                .unwrap()
                .contains("purpose")
        );
    }
    assert_eq!(
        f.agent("helper", "GET", "/support/operations/diagnose-1", None)
            .await
            .status,
        404
    );
    let first = f
        .agent("helper", "POST", "/support/operations", Some(input.clone()))
        .await;
    assert_eq!(first.status, 200, "{}", first.json());
    let receipt = first.json();
    assert_eq!(receipt["agent_stated_purpose"], purpose);
    assert_eq!(receipt["state"], "completed");
    assert_eq!(receipt["result"]["runtime_state"], "stopped");
    assert_eq!(receipt["result"]["guest_exec_state"], "unavailable");
    assert!(receipt.get("owner_token").is_none());
    assert!(receipt.get("permission").is_none());
    assert_eq!(
        f.agent("helper", "POST", "/support/operations", Some(input.clone()))
            .await
            .json(),
        receipt
    );
    assert_eq!(
        f.agent("helper", "GET", "/support/operations/diagnose-1", None)
            .await
            .json(),
        receipt
    );
    let mut conflicting_purpose = input.clone();
    conflicting_purpose["purpose"] = json!("A different support action");
    assert_eq!(
        f.agent(
            "helper",
            "POST",
            "/support/operations",
            Some(conflicting_purpose)
        )
        .await
        .status,
        409
    );
    let mut maximum_purpose = inspect("maximum-purpose");
    maximum_purpose["purpose"] = json!("界".repeat(500));
    let maximum = f
        .agent(
            "helper",
            "POST",
            "/support/operations",
            Some(maximum_purpose.clone()),
        )
        .await;
    assert_eq!(maximum.status, 200, "{}", maximum.json());
    assert_eq!(
        maximum.json()["agent_stated_purpose"],
        maximum_purpose["purpose"]
    );
    let mcp = safeyolo_proxy::coord_tools::Client {
        socket: Some(f.root.path().join("helper.sock")),
        token_file: f.root.path().join("data/agent_token"),
        home: None,
    };
    let mut through_mcp = inspect("mcp-logical-id-π");
    through_mcp["instance_id"] = json!(INSTANCE);
    assert_eq!(
        mcp.call("support_grants", &json!({})).await.unwrap()["instance_id"],
        INSTANCE
    );
    let mcp_receipt = mcp.call("support_operation", &through_mcp).await.unwrap();
    assert_eq!(mcp_receipt["state"], "completed");
    assert_eq!(
        mcp.call(
            "read_support_operation",
            &json!({"operation_id":"mcp-logical-id-π"})
        )
        .await
        .unwrap(),
        mcp_receipt
    );
    // A task can unwind while the proxy process stays live. Its abandoned
    // running receipt must become uncertain, rather than inherit that process.
    let private = fs::read_dir(f.root.path().join("data/support-operations"))
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .find(|path| {
            serde_json::from_slice::<Value>(&fs::read(path).unwrap()).unwrap()["operation_id"]
                == "mcp-logical-id-π"
        })
        .unwrap();
    let mut abandoned: Value = serde_json::from_slice(&fs::read(&private).unwrap()).unwrap();
    assert_eq!(abandoned["agent_stated_purpose"], purpose);
    abandoned["state"] = json!("running");
    abandoned["result"] = Value::Null;
    fs::write(private, abandoned.to_string()).unwrap();
    let unknown = mcp
        .call(
            "read_support_operation",
            &json!({"operation_id":"mcp-logical-id-π"}),
        )
        .await
        .unwrap();
    assert_eq!(unknown["state"], "outcome_unknown");
    assert_eq!(unknown["completion_verified"], false);
    assert_eq!(
        mcp.call("support_operation", &through_mcp).await.unwrap()["state"],
        "outcome_unknown"
    );

    for operation in [
        json!({"action":"guest_command","command":"sudo -n true","timeout_seconds":3}),
        json!({"action":"guest_log","path":"/app/agent_token"}),
        json!({"action":"guest_probe","timeout_seconds":15}),
        json!({"action":"lifecycle","operation":"start_sandbox"}),
    ] {
        let mut forbidden = inspect("forbidden");
        forbidden["operation"] = operation;
        assert_eq!(
            f.agent("helper", "POST", "/support/operations", Some(forbidden))
                .await
                .status,
            403
        );
    }
    for field in ["target_id", "instance_id"] {
        let mut forged = inspect("foreign");
        forged[field] = json!("ag-33333333333333333333333333333333");
        assert_eq!(
            f.agent("helper", "POST", "/support/operations", Some(forged))
                .await
                .status,
            403
        );
    }
    let mut forged = inspect("forged-initiator");
    forged["initiator"] = json!({"agent":"helper","agent_id":HELPER_ID,"run_id":RUN});
    assert_eq!(
        f.agent("helper", "POST", "/support/operations", Some(forged))
            .await
            .status,
        400
    );
    assert_eq!(
        f.agent("peer", "POST", "/support/operations", Some(input.clone()))
            .await
            .status,
        403
    );
    assert_ne!(
        f.agent("helper", "GET", "/admin/support-grants", None)
            .await
            .status,
        200
    );
    assert_eq!(
        f.admin_with_token(
            "synthetic-agent-token",
            "POST",
            "/admin/support-grants/incident/revoke",
            Some(json!({"expected_revision":applied["revision"]}))
        )
        .await
        .status,
        401
    );
    let mut conflicting = input;
    conflicting["expected_run"] = json!("different-input");
    assert_eq!(
        f.agent("helper", "POST", "/support/operations", Some(conflicting))
            .await
            .status,
        409
    );

    let target = f.root.path().join("agents/worker");
    fs::write(target.join("current-launch.json"), json!({"name":"worker","agent_id":WORKER_ID,"launch_id":"previous-launch","state":"exited","exit_code":7,"launcher":{"kind":"supervisor"},"command":SECRET,"error":SECRET,"hook_errors":[SECRET]}).to_string()).unwrap();
    let safe = f
        .agent(
            "helper",
            "POST",
            "/support/operations",
            Some(inspect("private-host-evidence")),
        )
        .await
        .json();
    assert_eq!(safe["result"]["exit_code"], 7);
    assert!(!safe.to_string().contains(SECRET));
    fs::write(target.join("runtime.json"), "corrupt retained handle").unwrap();
    let degraded = f
        .agent(
            "helper",
            "POST",
            "/support/operations",
            Some(inspect("degraded")),
        )
        .await
        .json();
    assert_eq!(degraded["result"]["runtime_state"], "unknown");
    fs::remove_file(target.join("runtime.json")).unwrap();

    let audit = fs::read_to_string(f.root.path().join("audit.jsonl")).unwrap();
    assert!(!audit.contains("ops.audit_validation_failed"));
    assert!(!audit.contains(SECRET));
    let events: Vec<Value> = audit
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    for phase in ["started", "finished"] {
        let selected: Vec<_> = events
            .iter()
            .filter(|event| {
                event["event"] == format!("agent.support_operation_{phase}")
                    && event["details"]["operation_id"] == "diagnose-1"
            })
            .collect();
        assert_eq!(
            selected.len(),
            1,
            "duplicate requests emitted another execution: {audit}"
        );
        assert_eq!(selected[0]["details"]["initiator"]["agent_id"], HELPER_ID);
        assert_eq!(selected[0]["details"]["target_id"], WORKER_ID);
        assert_eq!(selected[0]["details"]["agent_stated_purpose"], purpose);
        if phase == "started" {
            assert_eq!(selected[0]["severity"], "low");
        }
        assert_eq!(
            selected[0]["details"]["grant_revision"],
            applied["revision"]
        );
    }
    assert!(
        events
            .iter()
            .any(|event| event["event"] == "agent.support_operation_denied")
    );
    for denied in events
        .iter()
        .filter(|event| event["event"] == "agent.support_operation_denied")
    {
        assert_eq!(denied["details"]["agent_stated_purpose"], purpose);
        assert_eq!(denied["severity"], "high");
    }
    drop(backend);
    let _replacement = support_run(&f, "fedcba9876543210fedcba9876543210");
    let recovered = f
        .agent("helper", "GET", "/support/operations/diagnose-1", None)
        .await;
    assert_eq!(recovered.status, 200);
    assert_eq!(recovered.json()["initiator"]["run_id"], RUN);
    let restarted = f.restart().await;
    assert_eq!(
        restarted
            .agent(
                "helper",
                "POST",
                "/support/operations",
                Some(inspect("after-proxy-restart"))
            )
            .await
            .status,
        200
    );
    let revision = restarted
        .admin("GET", "/admin/support-grants", None)
        .await
        .json()["grants"][0]["revision"]
        .clone();
    let revoked = restarted
        .admin(
            "POST",
            "/admin/support-grants/incident/revoke",
            Some(json!({"expected_revision":revision})),
        )
        .await;
    assert_eq!(revoked.status, 200, "{}", revoked.json());
    assert_eq!(
        restarted
            .agent("helper", "GET", "/support/operations/diagnose-1", None)
            .await
            .status,
        403
    );
    restarted.stop().await;
}

#[test]
fn support_inspection_keeps_the_blocking_pool_available() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        // The existing connection-disconnect monitor occupies one worker.
        .max_blocking_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let response = runtime.block_on(async {
        let f = fixture().await;
        let _backend = support_run(&f, RUN);
        grant(&f, proposal()).await;
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            f.agent(
                "helper",
                "POST",
                "/support/operations",
                Some(inspect("one-blocking-owner")),
            ),
        )
        .await;
        if result.is_ok() {
            f.stop().await;
        }
        result
    });
    // Bound shutdown even when a regression strands a blocking admission.
    runtime.shutdown_timeout(Duration::from_secs(1));
    let response =
        response.expect("support nested a second blocking job inside its blocking owner");
    assert_eq!(response.status, 200, "{}", response.json());
    assert_eq!(response.json()["state"], "completed");
}

#[tokio::test]
async fn current_authority_and_target_are_checked_after_the_lifecycle_lock() {
    for change in [
        "narrow",
        "revoke",
        "expire",
        "rebind",
        "saved-revoke",
        "missing-source",
    ] {
        let f = fixture().await;
        let _backend = support_run(&f, RUN);
        let mut input = proposal();
        input["grant"]["lifecycle"] = json!(["stop_sandbox"]);
        if change == "expire" {
            input["grant"]["expires_at"] = json!(
                (time::OffsetDateTime::now_utc() + time::Duration::seconds(2))
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap()
            );
        }
        let applied = grant(&f, input).await;
        let target = f.root.path().join("agents/worker");
        let lock = lock_target_setup(&f);
        let mut operation = inspect("queued-operation");
        let saved_only = matches!(change, "saved-revoke" | "missing-source");
        if !saved_only {
            operation["operation"] = json!({"action":"lifecycle","operation":"stop_sandbox"});
        }
        let response = {
            let pending = f.agent("helper", "POST", "/support/operations", Some(operation));
            tokio::pin!(pending);
            let directory = f.root.path().join("data/support-operations");
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                tokio::select! {
                    response = &mut pending => panic!("operation escaped held lifecycle lock: {}", response.json()),
                    () = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
                if directory.is_dir()
                    && fs::read_dir(&directory)
                        .unwrap()
                        .flatten()
                        .any(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
                {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "operation did not reach the lock"
                );
            }
            match change {
                "saved-revoke" => {
                    let mut source = f.source().parse::<toml_edit::DocumentMut>().unwrap();
                    source.remove("support_grants");
                    fs::write(f.root.path().join("policy.toml"), source.to_string()).unwrap();
                }
                "missing-source" => {
                    fs::remove_file(f.root.path().join("policy.toml")).unwrap();
                }
                "narrow" => {
                    let mut next =
                        json!({"expected_revision":applied["revision"],"grant":applied["after"]});
                    next["grant"]["lifecycle"] = json!([]);
                    next["grant"]["acknowledgment"] = Value::Null;
                    grant(&f, next).await;
                }
                "revoke" => {
                    assert_eq!(
                        f.admin(
                            "POST",
                            "/admin/support-grants/incident/revoke",
                            Some(json!({"expected_revision":applied["revision"]}))
                        )
                        .await
                        .status,
                        200
                    );
                }
                "rebind" => {
                    // A human can move a durable ID and amend its grant while
                    // this call waits. The old directory's lock must not
                    // authorize operating on the replacement directory.
                    f.apply(&f.source().replace("[agents.worker]", "[agents.rebound]"))
                        .await;
                    let mut next =
                        json!({"expected_revision":applied["revision"],"grant":applied["after"]});
                    next["grant"]["targets"][0]["name"] = json!("rebound");
                    next["grant"]["acknowledgment"] = Value::Null;
                    grant(&f, next).await;
                }
                _ => tokio::time::sleep(Duration::from_secs(2)).await,
            }
            drop(lock);
            pending.await
        };
        assert_eq!(response.status, 200, "{}", response.json());
        assert_eq!(
            response.json()["state"],
            if saved_only { "completed" } else { "refused" },
            "{change}: {}",
            response.json()
        );
        assert_eq!(response.json()["completion_verified"], saved_only);
        assert!(
            !target.join("runtime.json").exists(),
            "{change} caused a runtime mutation"
        );
        assert!(!f.root.path().join("agents/rebound/runtime.json").exists());
        f.stop().await;
    }
}

#[test]
fn a_lost_http_reply_preserves_the_admitted_operation_without_replay() {
    // The unoptimized Admin receipt reader exceeds the default libtest stack.
    // Keep the observed eight-MiB stack requirement local to this fixture.
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(check_lost_http_reply())
        })
        .unwrap()
        .join()
        .unwrap();
}

async fn check_lost_http_reply() {
    let f = fixture().await;
    let _backend = support_run(&f, RUN);
    let mut selected = proposal();
    selected["grant"]["lifecycle"] = json!(["stop_sandbox"]);
    grant(&f, selected).await;
    let lock = lock_target_setup(&f);
    let mut input = inspect("lost-reply");
    input["operation"] = json!({"action":"lifecycle","operation":"stop_sandbox"});
    let purpose = input["purpose"].clone();
    {
        let pending = f.agent("helper", "POST", "/support/operations", Some(input.clone()));
        tokio::pin!(pending);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            tokio::select! {
                response = &mut pending => panic!("operation escaped held lifecycle lock: {}", response.json()),
                () = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
            let queued = f
                .agent("helper", "GET", "/support/operations/lost-reply", None)
                .await;
            if queued.status == 200 && queued.json()["state"] == "queued" {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "operation was not admitted"
            );
        }
        // Drop the actual HTTP client while its admitted operation is waiting.
    }
    drop(lock);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let receipt = loop {
        let response = f
            .agent("helper", "GET", "/support/operations/lost-reply", None)
            .await;
        assert_eq!(response.status, 200, "{}", response.json());
        let receipt = response.json();
        // Execution can finish before canonical audit delivery updates the receipt.
        if !matches!(receipt["state"].as_str(), Some("queued" | "running"))
            && receipt["audit_delivered"] == true
        {
            break receipt;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "operation or final audit did not finish: {receipt}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(receipt["state"], "completed", "{receipt}");
    assert_eq!(receipt["result"]["runtime_state"], "stopped");
    assert_eq!(receipt["agent_stated_purpose"], purpose);
    let operator_list = f
        .admin("POST", "/admin/support-operations/list", Some(json!({})))
        .await;
    assert_eq!(operator_list.status, 200, "{}", operator_list.json());
    assert_eq!(
        operator_list.json()["receipts"][0]["agent_stated_purpose"],
        purpose
    );
    for current in [false, true] {
        let detail = f
            .admin(
                "POST",
                "/admin/support-operations/read",
                Some(json!({"operation_id":"lost-reply","current":current})),
            )
            .await;
        assert_eq!(detail.status, 200, "{}", detail.json());
        assert_eq!(detail.json()["receipt"]["agent_stated_purpose"], purpose);
    }
    assert_eq!(
        f.agent("helper", "POST", "/support/operations", Some(input))
            .await
            .json(),
        receipt
    );
    assert!(!f.root.path().join("agents/worker/runtime.json").exists());
    let events = fs::read_to_string(f.root.path().join("audit.jsonl")).unwrap();
    let finished = events
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|event| {
            event["event"] == "agent.support_operation_finished"
                && event["details"]["operation_id"] == "lost-reply"
        })
        .count();
    assert_eq!(finished, 1);
    f.stop().await;
}

#[tokio::test]
async fn same_name_recreation_and_unacknowledged_or_stale_edits_cannot_grant_authority() {
    let f = fixture().await;
    let _backend = support_run(&f, RUN);
    assert_eq!(
        f.admin(
            "POST",
            "/admin/support-grants/incident/apply",
            Some(proposal())
        )
        .await
        .status,
        409
    );
    let mut selected = proposal();
    selected["grant"]["lifecycle"] = json!(["start_sandbox"]);
    let applied = grant(&f, selected).await;
    let mut stale_run = inspect("stale-run");
    stale_run["expected_run"] = json!(RUN);
    stale_run["operation"] = json!({"action":"lifecycle","operation":"start_sandbox"});
    let refused = f
        .agent("helper", "POST", "/support/operations", Some(stale_run))
        .await;
    assert_eq!(refused.status, 200, "{}", refused.json());
    assert_eq!(refused.json()["state"], "refused");
    assert!(!f.root.path().join("agents/worker/runtime.json").exists());
    let mut stale = proposal();
    stale["grant"]["guest_admin"] = json!(true);
    assert_eq!(
        f.admin(
            "POST",
            "/admin/support-grants/incident/preview",
            Some(stale)
        )
        .await
        .status,
        409
    );
    assert_eq!(
        f.admin(
            "POST",
            "/admin/support-grants/incident/revoke",
            Some(json!({"expected_revision":"stale"}))
        )
        .await
        .status,
        409
    );
    let mut document = f.source().parse::<toml_edit::DocumentMut>().unwrap();
    document["agents"]["worker"]["agent_id"] =
        toml_edit::value("ag-44444444444444444444444444444444");
    f.apply(&document.to_string()).await;
    assert_eq!(
        f.agent(
            "helper",
            "POST",
            "/support/operations",
            Some(inspect("old-target"))
        )
        .await
        .status,
        403
    );
    let mut new_target = inspect("new-target");
    new_target["target_id"] = json!("ag-44444444444444444444444444444444");
    assert_eq!(
        f.agent("helper", "POST", "/support/operations", Some(new_target))
            .await
            .status,
        403
    );
    assert_eq!(
        f.admin("GET", "/admin/support-grants", None).await.json()["grants"][0]["active"],
        false
    );
    assert_eq!(
        f.admin(
            "POST",
            "/admin/support-grants/incident/revoke",
            Some(json!({"expected_revision":applied["revision"]}))
        )
        .await
        .status,
        200
    );
    f.stop().await;
}
