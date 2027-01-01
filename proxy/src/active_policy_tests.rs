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

#[tokio::test]
async fn preview_target_and_renewal_use_active_identity_and_current_run() {
    use crate::desktop_preview::{Preview, PreviewAuthority};
    use std::time::Instant;

    let (root, mut proxy, path) = crate::active_policy_tests::fixture().await;
    let source = std::fs::read_to_string(&path).unwrap();
    let context = root
        .path()
        .join("agents/alice/config-share/host-launch-context.json");
    std::fs::create_dir_all(context.parent().unwrap()).unwrap();
    let generation = "1".repeat(32);
    std::fs::write(&context, json!({"generation":generation}).to_string()).unwrap();
    crate::host_platform::in_config(root.path().join("config.toml"), async {
        crate::host_runs::save("alice", &json!({"run_id":generation,"state":"running"})).unwrap();
        let agent = crate::active_policy(&proxy.runtime)
            .unwrap()
            .agent_metadata("alice")
            .unwrap()
            .unwrap();
        let mut preview = Preview::start(
            &proxy.runtime,
            &agent,
            0,
            None,
            None,
            PreviewAuthority::OperatorUntil(Instant::now() + Duration::from_secs(3600)),
        )
        .await
        .unwrap();
        std::fs::write(&path, "[controls.network]\naction='invalid'\n").unwrap();
        assert!(proxy.reload_policy_if_changed().await.is_err());
        std::fs::remove_file(&path).unwrap();
        assert!(preview.is_running());
        let current = preview.expiring_access().unwrap();
        let request = crate::expiring_access::Extend {
            id: current.id,
            revision: current.revision,
            add_seconds: 1,
            mattermost_operator: None,
        };
        let extension = preview.extend_expiring_access(&request).unwrap();
        assert_eq!(
            extension.current.expires_at.unwrap(),
            extension.previous.expires_at.unwrap() + 1
        );

        std::fs::write(&context, json!({"generation":"2".repeat(32)}).to_string()).unwrap();
        assert!(!preview.is_running());
        assert!(preview.expiring_access().is_none());
        assert!(preview.extend_expiring_access(&request).is_err());
        preview.close().await;
        std::fs::write(&context, json!({"generation":generation}).to_string()).unwrap();
        std::fs::write(&path, &source).unwrap();
        for candidate in [
            source.replace(&agent.id, "ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            String::new(),
        ] {
            crate::apply_native_policy(&proxy.runtime, &source, None, None).unwrap();
            let mut preview = Preview::start(
                &proxy.runtime,
                &agent,
                0,
                None,
                None,
                PreviewAuthority::OperatorUntil(Instant::now() + Duration::from_secs(3600)),
            )
            .await
            .unwrap();
            let current = preview.expiring_access().unwrap();
            crate::apply_native_policy(&proxy.runtime, &candidate, None, None).unwrap();
            assert!(!preview.is_running());
            assert!(preview.expiring_access().is_none());
            assert!(
                preview
                    .extend_expiring_access(&crate::expiring_access::Extend {
                        id: current.id,
                        revision: current.revision,
                        add_seconds: 1,
                        mattermost_operator: None,
                    })
                    .is_err()
            );
            preview.close().await;
        }
    })
    .await;
    proxy.shutdown().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn sandbox_inspection_uses_active_targets_and_live_observations() {
    use crate::operator_actions::host_inspect::{Parameters, observe};

    let (root, mut proxy, path) = fixture().await;
    let target = || {
        Parameters::parse(json!({"target":{
            "kind":"sandbox_workload", "agent_id":"ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        }}))
        .unwrap()
    };
    let view = "sandbox_workload_state";
    assert!(
        target()
            .subject(&active_policy(&proxy.runtime).unwrap())
            .contains("sandbox alice")
    );

    std::fs::write(&path, "[controls.network]\naction='invalid'\n").unwrap();
    assert!(proxy.reload_policy_if_changed().await.is_err());
    std::fs::remove_file(&path).unwrap();
    let observed = observe(target(), Value::Null, view, &proxy.runtime)
        .await
        .unwrap();
    assert_eq!(observed["agent"], "alice");
    assert_eq!(observed["backend"], "gvisor");
    assert_eq!(observed["state"], "stopped");

    // Platform observations remain live even when the policy source is absent.
    host_platform::with_config(root.path().join("config.toml"), || {
        std::fs::create_dir_all(host_runs::path("alice").parent().unwrap()).unwrap();
        host_runs::save("alice", &json!({"state":"running", "run_id":"unverified"})).unwrap();
    });
    let changed = observe(target(), Value::Null, view, &proxy.runtime)
        .await
        .unwrap();
    assert_eq!(changed["state"], "unknown");

    std::fs::write(&path, SOURCE).unwrap();
    for source in [
        SOURCE.replace(
            "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ),
        String::new(),
    ] {
        apply_native_policy(&proxy.runtime, &source, None, None).unwrap();
        assert_eq!(
            observe(target(), Value::Null, view, &proxy.runtime)
                .await
                .unwrap_err(),
            "Approved sandbox identity unavailable"
        );
    }
    proxy.shutdown().await;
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
        tokio::task::spawn_blocking(move || apply_native_policy(&state, &candidate, None, None)),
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
        apply_native_policy(&proxy.runtime, source, None, None).unwrap();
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
        None,
        None,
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

fn assert_gateway_generation(runtime: &Runtime) {
    let folder = runtime
        .policy
        .as_ref()
        .unwrap()
        .agent_metadata("alice")
        .unwrap()
        .unwrap()
        .folder
        .unwrap();
    let store = runtime.gateway_grants.as_ref().unwrap();
    let view = runtime.gateway_grant_view.as_ref().unwrap();
    for path in ["/old", "/new", "/saved", "/candidate"] {
        let granted = store
            .check_active_grant(
                view,
                grants::RequestScope {
                    agent: "alice",
                    service: "mail",
                    method: "DELETE",
                    path,
                },
                time::OffsetDateTime::now_utc(),
                runtime.policy.as_deref(),
                None,
            )
            .unwrap();
        assert_eq!(
            granted.is_some(),
            path == folder,
            "mixed policy and grants at {folder}: {path}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gateway_readers_keep_policy_and_grants_together_through_activation_reload_and_rollback() {
    use std::sync::{
        Barrier,
        atomic::{AtomicBool, Ordering},
    };
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("policy")).unwrap();
    std::fs::create_dir(root.path().join("services")).unwrap();
    std::fs::create_dir(root.path().join("builtin")).unwrap();
    let source = format!(
        "{SOURCE}\n[[agents.alice.grants]]\ngrant_id='grt_published'\nservice='mail'\nmethod='DELETE'\npath='/old'\nscope='remembered'\ncreated='2026-01-01T00:00:00Z'\nexpires='2099-01-01T00:00:00Z'\n"
    );
    let path = root.path().join("policy/policy.toml");
    std::fs::write(&path, &source).unwrap();
    let mut config = settings(root.path());
    config.gateway_services_dir = Some(root.path().join("services"));
    config.gateway_builtin_services_dir = Some(root.path().join("builtin"));
    let mut proxy = Proxy::start(config.clone()).await.unwrap();
    let held = proxy.runtime.read().unwrap().clone();
    assert_gateway_generation(&held);
    let start = Arc::new(Barrier::new(5));
    let stop = Arc::new(AtomicBool::new(false));
    let readers = (0..4)
        .map(|_| {
            let (state, start, stop) = (proxy.runtime.clone(), start.clone(), stop.clone());
            std::thread::spawn(move || {
                start.wait();
                let mut reads = 0;
                while !stop.load(Ordering::Acquire) {
                    let runtime = state.read().unwrap().clone();
                    assert_gateway_generation(&runtime);
                    reads += 1;
                    std::thread::yield_now();
                }
                reads
            })
        })
        .collect::<Vec<_>>();
    start.wait();
    for target in ["/new", "/old"].into_iter().cycle().take(6) {
        apply_native_policy(&proxy.runtime, &source.replace("/old", target), None, None).unwrap();
    }
    let changed = source.replace("/old", "/new");
    std::fs::write(&path, &changed).unwrap();
    assert!(reload_native_policy(&proxy.runtime, None).unwrap());
    let accepted = proxy.runtime.read().unwrap().clone();
    assert_gateway_generation(&accepted);
    let invalid = "[controls.network]\naction='invalid'\n";
    std::fs::write(&path, invalid).unwrap();
    assert!(reload_native_policy(&proxy.runtime, None).is_err());
    assert!(Arc::ptr_eq(&accepted, &proxy.runtime.read().unwrap()));
    assert!(apply_native_policy(&proxy.runtime, invalid, None, None).is_err());
    assert_gateway_generation(&proxy.runtime.read().unwrap());
    let saved = source.replace("/old", "/saved");
    std::fs::write(&path, &saved).unwrap();
    let state = proxy.runtime.clone();
    let candidate_path = path.clone();
    let result = tokio::task::spawn_blocking(move || {
        adopt_native_policy(
            &state,
            |source, runtime, _| {
                let candidate = source.replace("/saved", "/candidate");
                let policy = runtime
                    .policy
                    .as_ref()
                    .unwrap()
                    .reload_native_source(&candidate, &candidate_path)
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
    assert_gateway_generation(&proxy.runtime.read().unwrap());
    // A no-op edit cannot activate the saved grant or policy generation.
    let store = proxy
        .runtime
        .read()
        .unwrap()
        .gateway_grants
        .clone()
        .unwrap();
    let mut activate = native_policy_activation(&proxy.runtime, path.clone());
    assert!(
        !store
            .revoke_grant(
                "alice",
                "grt_missing",
                time::OffsetDateTime::now_utc(),
                &mut activate
            )
            .unwrap()
    );
    drop(activate);
    assert_gateway_generation(&proxy.runtime.read().unwrap());
    std::fs::write(&path, &source).unwrap();
    proxy.reload(config).await.unwrap();
    assert_gateway_generation(&proxy.runtime.read().unwrap());
    stop.store(true, Ordering::Release);
    for reader in readers {
        assert!(reader.join().unwrap() > 0);
    }
    assert_gateway_generation(&held);
    // Sparse authored once grants gain durable identity before admission.
    let sparse = source
        .replace("grant_id='grt_published'\n", "")
        .replace("scope='remembered'", "scope='once'")
        .replace(
            "created='2026-01-01T00:00:00Z'\nexpires='2099-01-01T00:00:00Z'\n",
            "",
        );
    std::fs::write(&path, sparse).unwrap();
    assert!(reload_native_policy(&proxy.runtime, None).unwrap());
    let current = proxy.runtime.read().unwrap().clone();
    let lease = store
        .check_active_grant(
            current.gateway_grant_view.as_ref().unwrap(),
            grants::RequestScope {
                agent: "alice",
                service: "mail",
                method: "DELETE",
                path: "/old",
            },
            time::OffsetDateTime::now_utc(),
            current.policy.as_deref(),
            None,
        )
        .unwrap()
        .unwrap();
    assert!(
        std::fs::read_to_string(&path)
            .unwrap()
            .contains(&lease.grant().grant_id)
    );
    let mut activate = native_policy_activation(&proxy.runtime, path.clone());
    assert_eq!(
        store
            .finish_response(
                lease,
                Some(200),
                time::OffsetDateTime::now_utc(),
                &mut activate
            )
            .unwrap(),
        grants::ResponseOutcome::Consumed
    );
    drop(activate);
    assert!(
        grants::Store::open(&path, time::OffsetDateTime::now_utc())
            .unwrap()
            .list_grants(time::OffsetDateTime::now_utc())
            .unwrap()
            .is_empty()
    );
    let selected = proxy.runtime.read().unwrap().clone();
    let saved = std::fs::read_to_string(&path).unwrap();
    let unselected = path.with_file_name("unselected.toml");
    std::fs::write(&unselected, &saved).unwrap();
    let mut activate = native_policy_activation(&proxy.runtime, unselected);
    assert!(
        activate(
            &saved,
            approvals::PolicyActivation::Candidate,
            Some(store.view().unwrap())
        )
        .is_err()
    );
    drop(activate);
    assert!(Arc::ptr_eq(&selected, &proxy.runtime.read().unwrap()));
    proxy.shutdown().await;
}
