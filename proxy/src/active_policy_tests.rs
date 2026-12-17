//! Runtime consumers acquire one published generation and release its lock.

use super::*;

const SOURCE: &str = "budget=40\n[hosts.'allowed.invalid']\negress='allow'\n[agents.alice]\nagent_id='ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'\nfolder='/old'\nmounts=['/owned:/work:rw']\n[agents.alice.lifecycle]\nmode='on_demand'\n[agents.policy_only.hosts.'example.invalid']\negress='deny'\n";

fn settings(root: &Path) -> Config {
    let mut config: Config = serde_json::from_value(json!({"native_product":true,
        "policy_file":root.join("policy/policy.toml"),
        "data_dir":root.join("data"),"listeners":[{"agent_id":"alice","socket_path":root.join("alice.sock")}],
        "admin_port":0,"readiness_file":root.join("ready"),
        "audit_log_path":root.join("audit.jsonl"),"flow_store_enabled":false,
        "circuit_breaker_enabled":false})).unwrap();
    config.native_config_dir = Some(root.to_owned());
    config
}

async fn fixture() -> (tempfile::TempDir, Proxy, PathBuf) {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("policy")).unwrap();
    let path = root.path().join("policy/policy.toml");
    std::fs::write(&path, SOURCE).unwrap();
    let proxy = Proxy::start(settings(root.path())).await.unwrap();
    (root, proxy, path)
}

fn effect(policy: &policy::Policy, now: f64, charge: bool) -> policy::Effect {
    policy
        .evaluate(
            policy::NetworkRequest {
                host: "allowed.invalid",
                port: Some(80),
                method: "GET",
                path: "/",
                agent: Some("alice"),
            },
            now,
            charge,
        )
        .unwrap()
        .effect
}

fn assert_generation(active: &policy::Policy, folder: &str, expected: policy::Effect) {
    let agent = active.agent_metadata("alice").unwrap().unwrap();
    assert_eq!(agent.folder.as_deref(), Some(folder));
    assert_eq!(agent.id, "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    assert_eq!(effect(active, policy::current_time_ms(), false), expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn saved_activation_rejection_and_removal_keep_the_published_generation() {
    let (root, mut proxy, path) = fixture().await;
    let initial = active_policy(&proxy.runtime).unwrap();
    assert_eq!(initial.identity_root(), Some(root.path()));
    assert_ne!(initial.identity_root(), path.parent());
    let instance = "sy-11111111111111111111111111111111";
    std::fs::write(root.path().join("config.toml"), "").unwrap();
    std::fs::write(root.path().join("data/instance_id"), instance).unwrap();
    crate::coord_rooms::bootstrap(initial.identity_root().unwrap()).unwrap();
    let now = policy::current_time_ms();
    assert_eq!(effect(&initial, now, true), policy::Effect::Allow);
    let budget = initial.budget_stats(now).unwrap();
    let changed = SOURCE.replace("/old", "/new");
    std::fs::write(&path, &changed).unwrap();
    assert_generation(
        &active_policy(&proxy.runtime).unwrap(),
        "/old",
        policy::Effect::Allow,
    );
    assert_eq!(
        native_policy_status(&proxy.runtime).unwrap()["status"],
        "saved_differs"
    );

    // Keep an old snapshot alive while a writer activates. No read guard may
    // survive acquisition, including while a caller waits for other work.
    let state = proxy.runtime.clone();
    let candidate = changed.clone();
    tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || apply_native_policy(&state, &candidate)),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    let accepted = active_policy(&proxy.runtime).unwrap();
    assert!(!Arc::ptr_eq(&initial, &accepted));
    assert_generation(&initial, "/old", policy::Effect::Allow);
    assert_generation(&accepted, "/new", policy::Effect::Allow);
    assert_eq!(accepted.identity_root(), Some(root.path()));
    let owner: String = crate::coord_rooms::open(accepted.identity_root().unwrap())
        .unwrap()
        .query_row("SELECT id FROM instance", [], |row| row.get(0))
        .unwrap();
    assert_eq!(owner, instance);
    assert_eq!(accepted.budget_stats(now).unwrap(), budget);

    // An invalid edit tries to remove Alice and the permission. The saved edit
    // removes no active authority or metadata.
    std::fs::write(&path, "[controls.network]\naction='invalid'\n").unwrap();
    assert!(proxy.reload_policy_if_changed().await.is_err());
    let rejected = active_policy(&proxy.runtime).unwrap();
    assert!(Arc::ptr_eq(&accepted, &rejected));
    assert_generation(&rejected, "/new", policy::Effect::Allow);
    assert_eq!(
        native_policy_status(&proxy.runtime).unwrap()["status"],
        "saved_differs"
    );
    std::fs::remove_file(&path).unwrap();
    assert!(proxy.reload_policy_if_changed().await.is_err());
    assert!(Arc::ptr_eq(
        &accepted,
        &active_policy(&proxy.runtime).unwrap()
    ));
    assert_eq!(
        native_policy_status(&proxy.runtime).unwrap()["status"],
        "saved_unreadable"
    );
    let current = proxy.runtime.read().unwrap().clone();
    assert!(
        current
            .audit
            .wait_for_drain(Duration::from_secs(5))
            .unwrap()
    );
    let events = std::fs::read_to_string(current.audit.path()).unwrap();
    assert!(
        events
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .any(|row| {
                row["event"] == "ops.policy_error" && row["details"]["native_watcher"] == "failed"
            })
    );
    assert_eq!(rejected.budget_stats(now).unwrap(), budget);
    proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watcher_and_explicit_reload_publish_the_same_policy_and_metadata_view() {
    let (root, mut proxy, path) = fixture().await;
    let initial = active_policy(&proxy.runtime).unwrap();
    let now = policy::current_time_ms();
    assert_eq!(effect(&initial, now, true), policy::Effect::Allow);
    let budget = initial.budget_stats(now).unwrap();
    std::fs::write(&path, SOURCE.replace("/old", "/watched")).unwrap();
    assert!(proxy.reload_policy_if_changed().await.unwrap());
    let watched = active_policy(&proxy.runtime).unwrap();
    assert_generation(&watched, "/watched", policy::Effect::Allow);
    assert!(!Arc::ptr_eq(&initial, &watched));
    std::fs::write(&path, SOURCE.replace("/old", "/explicit")).unwrap();
    proxy.reload(settings(root.path())).await.unwrap();
    let explicit = active_policy(&proxy.runtime).unwrap();
    assert_generation(&explicit, "/explicit", policy::Effect::Allow);
    assert!(!Arc::ptr_eq(&watched, &explicit));
    assert_eq!(explicit.identity_root(), Some(root.path()));
    assert_eq!(explicit.budget_stats(now).unwrap(), budget);
    std::fs::write(&path, "[controls.network]\naction='invalid'\n").unwrap();
    assert!(proxy.reload(settings(root.path())).await.is_err());
    assert!(Arc::ptr_eq(
        &explicit,
        &active_policy(&proxy.runtime).unwrap()
    ));
    assert_generation(
        &active_policy(&proxy.runtime).unwrap(),
        "/explicit",
        policy::Effect::Allow,
    );
    proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rollback_restores_active_metadata_instead_of_unactivated_saved_metadata() {
    let (root, proxy, path) = fixture().await;
    let initial = active_policy(&proxy.runtime).unwrap();
    let saved = SOURCE.replace("/old", "/saved");
    std::fs::write(&path, &saved).unwrap();
    let state = proxy.runtime.clone();
    let target = path.clone();
    let result = tokio::task::spawn_blocking(move || {
        adopt_native_policy(
            &state,
            |source, runtime, _| {
                let candidate = source.replace("/saved", "/candidate");
                let policy = runtime
                    .policy
                    .as_ref()
                    .unwrap()
                    .reload_native_source(&candidate, &target)
                    .unwrap();
                Ok((candidate, policy))
            },
            || Err(approvals::invalid("controlled receipt failure")),
        )
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap_err().kind, approvals::ErrorKind::Activation);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), saved);
    let restored = active_policy(&proxy.runtime).unwrap();
    assert_generation(&restored, "/old", policy::Effect::Allow);
    assert_eq!(restored.policy_hash(), initial.policy_hash());
    assert_eq!(restored.identity_root(), Some(root.path()));
    proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_readers_never_mix_policy_and_agent_metadata() {
    use std::sync::{
        Barrier,
        atomic::{AtomicBool, Ordering},
    };
    let (_root, proxy, _path) = fixture().await;
    let start = Arc::new(Barrier::new(5));
    let stop = Arc::new(AtomicBool::new(false));
    let readers = (0..4)
        .map(|_| {
            let state = proxy.runtime.clone();
            let start = start.clone();
            let stop = stop.clone();
            std::thread::spawn(move || {
                let held = active_policy(&state).unwrap();
                start.wait();
                let mut reads = 0;
                loop {
                    let active = active_policy(&state).unwrap();
                    let folder = active
                        .agent_metadata("alice")
                        .unwrap()
                        .unwrap()
                        .folder
                        .unwrap();
                    match folder.as_str() {
                        "/old" => assert_generation(&active, "/old", policy::Effect::Allow),
                        "/new" => assert_generation(&active, "/new", policy::Effect::Deny),
                        _ => panic!("unpublished metadata"),
                    }
                    reads += 1;
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    std::thread::yield_now();
                }
                assert_generation(&held, "/old", policy::Effect::Allow);
                reads
            })
        })
        .collect::<Vec<_>>();
    start.wait();
    let changed = SOURCE
        .replace("/old", "/new")
        .replace("egress='allow'", "egress='deny'");
    for source in [changed.as_str(), SOURCE].into_iter().cycle().take(8) {
        apply_native_policy(&proxy.runtime, source).unwrap();
    }
    stop.store(true, Ordering::Release);
    for reader in readers {
        assert!(reader.join().unwrap() > 0);
    }
    proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn room_member_names_and_principal_ids_are_reacquired_after_provider_io() {
    let (_root, proxy, _path) = fixture().await;
    let initial = active_policy(&proxy.runtime).unwrap();
    let principal = initial.evidence_agent_id("alice").unwrap().to_owned();
    assert_eq!(initial.agent_identities(), [("alice", principal.as_str())]);
    drop(initial);
    let (send, receive) = tokio::sync::oneshot::channel();
    let state = proxy.runtime.clone();
    let member_id = principal.clone();
    let provider = tokio::spawn(async move {
        receive.await.unwrap();
        let active = active_policy(&state).unwrap();
        active.agent_name(&member_id).map(str::to_owned)
    });
    apply_native_policy(
        &proxy.runtime,
        &SOURCE.replace("agents.alice", "agents.alicia"),
    )
    .unwrap();
    send.send(()).unwrap();
    assert_eq!(provider.await.unwrap().as_deref(), Some("alicia"));
    let current = active_policy(&proxy.runtime).unwrap();
    assert!(current.evidence_agent_id("alice").is_none());
    assert!(current.agent_metadata("alice").unwrap().is_none());
    assert!(current.agent_metadata("alicia").unwrap().is_some());
    assert_eq!(
        current.evidence_agent_id("alicia"),
        Some(principal.as_str())
    );
    proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_startup_never_serves_or_publishes_policy() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("policy")).unwrap();
    std::fs::write(
        root.path().join("policy/policy.toml"),
        "[controls.network]\naction='invalid'\n",
    )
    .unwrap();
    assert!(Proxy::start(settings(root.path())).await.is_err());
    assert!(!root.path().join("ready").exists());
    assert!(!root.path().join("alice.sock").exists());
}

#[test]
fn active_agent_metadata_excludes_authority_and_rejects_ambiguous_identity() {
    let source = format!(
        "{SOURCE}\n[agents.alice.services.demo]\ncapability='reader'\ntoken='private-reference'\n"
    );
    let registry = crate::services::Registry::from_sources(&[("demo.yaml".into(),
        "schema_version: 1\nname: demo\ndefault_host: demo.invalid\ncapabilities:\n  reader:\n    routes: [{methods: [GET], path: /read}]\n".into())], &[]).unwrap();
    let policy = policy::Policy::native_source(
        &source,
        Path::new("/owned/policy.toml"),
        Some(Arc::new(registry)),
        0.,
    )
    .unwrap();
    let agent = policy.agent_metadata("alice").unwrap().unwrap();
    assert_eq!(agent.mounts, ["/owned:/work:rw"]);
    assert!(agent.lifecycle.is_some());
    let metadata = serde_json::to_value(&agent).unwrap();
    assert!(metadata.get("services").is_none());
    assert!(!metadata.to_string().contains("private-reference"));
    assert!(policy.agent_metadata("policy_only").unwrap().is_none());
    let duplicate =
        format!("{SOURCE}\n[agents.other]\nagent_id='ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'\n");
    let policy =
        policy::Policy::native_source(&duplicate, Path::new("/owned/policy.toml"), None, 0.)
            .unwrap();
    assert!(policy.agent_metadata("alice").is_err());
    assert!(policy.agent_identities().is_empty());
    assert!(
        policy
            .agent_name("ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .is_none()
    );
    assert!(policy.agent_name("").is_none());
}
