//! Desktop-preview active-policy tests moved out of `safeyolo-proxy-runtime`
//! alongside `desktop_preview`.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use serde_json::json;

use crate::{Config, Error, Proxy, desktop_preview::Preview, desktop_preview::PreviewAuthority};

const SOURCE: &str = "budget=40\n[hosts.'allowed.invalid']\negress='allow'\n[agents.alice]\nagent_id='ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'\nfolder='/old'\nmounts=['/owned:/work:rw']\n[agents.alice.lifecycle]\nmode='on_demand'\n[agents.policy_only.hosts.'example.invalid']\negress='deny'\n";

fn settings(root: &Path) -> Config {
    let mut config: Config = serde_json::from_value(json!({
        "native_product": true,
        "policy_file": root.join("policy/policy.toml"),
        "data_dir": root.join("data"),
        "listeners": [{"agent_id": "alice", "socket_path": root.join("alice.sock")}],
        "admin_port": 0,
        "readiness_file": root.join("ready"),
        "audit_log_path": root.join("audit.jsonl"),
        "flow_store_enabled": false,
        "circuit_breaker_enabled": false
    }))
    .unwrap();
    config.native_config_dir = Some(root.to_owned());
    config
}

async fn start_proxy(config: Config) -> Result<Proxy, Error> {
    struct NoopHttp;
    impl safeyolo_proxy::http_support::HttpHandler for NoopHttp {
        fn after_reload(&self) -> Arc<dyn safeyolo_proxy::http_support::HttpHandler> {
            Arc::new(NoopHttp)
        }
        fn clear(&self) {}
        fn shutdown(&self) -> safeyolo_proxy::http_support::ShutdownFuture<'_> {
            Box::pin(async {})
        }
        fn serve_request(
            &self,
            _runtime: Arc<safeyolo_proxy::Runtime>,
            _state: safeyolo_proxy::RuntimeState,
            _identity: safeyolo_proxy::ConnectionIdentity,
            _request: hyper::Request<hyper::body::Incoming>,
            _upgrades: safeyolo_proxy::UpgradeTasks,
        ) -> safeyolo_proxy::http_support::RequestFuture {
            Box::pin(async { unreachable!("noop HTTP handler in host-lifecycle test") })
        }
    }
    Proxy::start_with_ports(
        config,
        safeyolo_admin_api::route,
        Arc::new(NoopHttp),
        safeyolo_proxy::coord_support::noop_coord(),
        crate::default_lifecycle(),
        crate::default_outcomes(),
        safeyolo_jobs_signals::default_jobs(),
    )
    .await
}

async fn fixture() -> (tempfile::TempDir, Proxy, PathBuf) {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("policy")).unwrap();
    let path = root.path().join("policy/policy.toml");
    std::fs::write(&path, SOURCE).unwrap();
    let proxy = start_proxy(settings(root.path())).await.unwrap();
    (root, proxy, path)
}

#[tokio::test]
async fn preview_target_and_renewal_use_active_identity_and_current_run() {
    let (root, mut proxy, path) = fixture().await;
    let source = std::fs::read_to_string(&path).unwrap();
    let context = root
        .path()
        .join("agents/alice/config-share/host-launch-context.json");
    std::fs::create_dir_all(context.parent().unwrap()).unwrap();
    let generation = "1".repeat(32);
    std::fs::write(&context, json!({"generation":generation}).to_string()).unwrap();
    let state = proxy.runtime_for_test();
    crate::host_platform::in_config(root.path().join("config.toml"), async {
        crate::host_runs::save("alice", &json!({"run_id":generation,"state":"running"})).unwrap();
        let agent = crate::active_policy(&state)
            .unwrap()
            .agent_metadata("alice")
            .unwrap()
            .unwrap();
        let mut preview = Preview::start(
            &state,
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
            crate::apply_native_policy(&state, &source, None, None).unwrap();
            let mut preview = Preview::start(
                &state,
                &agent,
                0,
                None,
                None,
                PreviewAuthority::OperatorUntil(Instant::now() + Duration::from_secs(3600)),
            )
            .await
            .unwrap();
            let current = preview.expiring_access().unwrap();
            crate::apply_native_policy(&state, &candidate, None, None).unwrap();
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
