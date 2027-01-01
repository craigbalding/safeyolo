//! Coordination, Agent API, Peer Support runtime, Project workflow, and Factory
//! orchestration layered above `safeyolo-proxy-runtime`.

pub(crate) use safeyolo_host_lifecycle::{
    coord_supervisor, desktop_present, host_agents, host_boot, host_client_auth, host_commands,
    host_launch, host_lifecycle, operator_actions, vm_incidents,
};
pub(crate) use safeyolo_jobs_signals::host_execution;
pub(crate) use safeyolo_proxy::*;

pub mod agent_api;
#[doc(hidden)]
pub mod agent_watch;
#[path = "coord_runtime/coord_rooms_runtime.rs"]
pub mod coord_rooms;
#[path = "dispatch/request.rs"]
pub mod dispatch_request;
pub mod dispatch {
    pub use super::dispatch_request as request;
    pub use safeyolo_proxy::dispatch::*;
}
#[path = "coord_runtime/factory_runtime.rs"]
pub mod factory;
pub mod factory_proposals;
#[doc(hidden)]
#[path = "coord_runtime/peer_support_runtime.rs"]
pub mod peer_support;
#[path = "coord_runtime/project_runtime.rs"]
pub mod project;

use std::{any::Any, path::Path, path::PathBuf, sync::Arc};

use safeyolo_host_lifecycle::HostProxyLifecycle;
use safeyolo_proxy::{
    Config, Error, Runtime, RuntimeState,
    coord_support::{CoordFuture, CoordRuntimePort, JobDeliveryError},
    proxy_lifecycle::{LifecycleFuture, ProxyLifecycle},
};
use serde_json::Value;

/// Concrete coordination handle stored in `Runtime.coord`.
///
/// Owns both the runtime-scoped `CoordClient` facade (preserving its underlying
/// transport/namespace owner across reloads) and the process-wide diagnostic
/// retention state used by `peer_support::diagnostics`.
pub struct CoordRuntimeHandle {
    client: Arc<agent_api::CoordClient>,
    diagnostic_retention: Arc<peer_support::diagnostics::Retention>,
}

impl CoordRuntimeHandle {
    pub fn new(config: &Config) -> Self {
        let client = Arc::new(
            agent_api::CoordClient::new(
                config.policy_file.clone(),
                config
                    .native_config_dir
                    .as_ref()
                    .map(|_| config.data_dir().join("coord")),
            )
            .with_instance_root(config.native_config_dir.as_deref())
            .with_collaboration_config(config.collaboration.clone()),
        );
        Self {
            client,
            diagnostic_retention: Arc::default(),
        }
    }

    pub fn client(&self) -> &Arc<agent_api::CoordClient> {
        &self.client
    }

    pub fn diagnostic_retention(&self) -> &Arc<peer_support::diagnostics::Retention> {
        &self.diagnostic_retention
    }
}

/// Access the concrete `CoordRuntimeHandle` installed on `runtime`.
pub fn coord_handle(runtime: &Runtime) -> &CoordRuntimeHandle {
    runtime
        .coord
        .as_any()
        .downcast_ref::<CoordRuntimeHandle>()
        .expect("safeyolo-coord-runtime CoordRuntimeHandle must be installed on Runtime")
}

/// Access the concrete `CoordClient` installed on `runtime`, if present.
pub fn try_coord_client(runtime: &Runtime) -> Option<&Arc<agent_api::CoordClient>> {
    runtime
        .coord
        .as_any()
        .downcast_ref::<CoordRuntimeHandle>()
        .map(CoordRuntimeHandle::client)
}

/// Access the concrete `CoordClient` installed on `runtime`.
pub fn coord_client(runtime: &Runtime) -> &Arc<agent_api::CoordClient> {
    coord_handle(runtime).client()
}

/// Access the diagnostic retention state installed on `runtime`.
pub fn diagnostic_retention(runtime: &Runtime) -> &Arc<peer_support::diagnostics::Retention> {
    coord_handle(runtime).diagnostic_retention()
}

impl CoordRuntimePort for CoordRuntimeHandle {
    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }

    fn after_reload(&self, config: &Config) -> Arc<dyn CoordRuntimePort> {
        let client = Arc::new(
            agent_api::CoordClient::with_owner(self.client.owner(), config.policy_file.clone())
                .with_instance_root(config.native_config_dir.as_deref())
                .with_collaboration_config(config.collaboration.clone()),
        );
        Arc::new(Self {
            client,
            diagnostic_retention: self.diagnostic_retention.clone(),
        })
    }

    fn resource_queues(&self) -> Value {
        self.client.resource_queues()
    }

    fn operator_signal_fingerprint(&self) -> Result<[u8; 32], Error> {
        agent_api::coord::signals::operator_fingerprint(&self.client)
            .map_err(|error| -> Error { error.1.into() })
    }

    fn send_approval_notice<'a>(
        &'a self,
        agent_name: &'a str,
        agent_id: &'a str,
        body: &'a str,
    ) -> CoordFuture<'a, Result<(), Error>> {
        Box::pin(async move {
            self.client
                .send_approval_notice(agent_name, agent_id, body)
                .await
                .map(|_| ())
                .map_err(|error| -> Error { format!("{error:?}").into() })
        })
    }

    fn send_job_result<'a>(
        &'a self,
        config_path: &'a Path,
        room: &'a str,
        job_name: &'a str,
        body: &'a str,
    ) -> CoordFuture<'a, Result<Value, JobDeliveryError>> {
        Box::pin(async move {
            let client = agent_api::coord::OperatorCoord::open(config_path)
                .map_err(|error| JobDeliveryError::failed(error.to_string()))?;
            client
                .send_job_result(room, job_name, body)
                .await
                .map_err(|error| JobDeliveryError {
                    message: error.to_string(),
                    unknown: error.unknown,
                })
        })
    }

    fn prepare_signal_message<'a>(
        &'a self,
        config_path: &'a Path,
        room: &'a str,
        body: &'a str,
        recipients: &'a [String],
    ) -> CoordFuture<'a, Result<Value, Error>> {
        Box::pin(async move {
            let coord = agent_api::coord::OperatorCoord::open(config_path)?;
            let prepared = coord
                .prepare_for_agent_ids(room, body, "text/plain", recipients)
                .await?;
            Ok(serde_json::to_value(prepared)?)
        })
    }

    fn authorize_prepared_signal<'a>(
        &'a self,
        config_path: &'a Path,
        room: &'a str,
        prepared: &'a Value,
    ) -> CoordFuture<'a, Result<(), Error>> {
        Box::pin(async move {
            let coord = agent_api::coord::OperatorCoord::open(config_path)?;
            let prepared: agent_api::coord::PreparedMessage =
                serde_json::from_value(prepared.clone())?;
            coord.authorize_prepared(room, &prepared).await?;
            Ok(())
        })
    }

    fn find_prepared_signal<'a>(
        &'a self,
        config_path: &'a Path,
        room: &'a str,
        prepared: &'a Value,
    ) -> CoordFuture<'a, Result<Option<u64>, Error>> {
        Box::pin(async move {
            let coord = agent_api::coord::OperatorCoord::open(config_path)?;
            let prepared: agent_api::coord::PreparedMessage =
                serde_json::from_value(prepared.clone())?;
            coord.find_prepared(room, &prepared).await
        })
    }

    fn publish_prepared_signal<'a>(
        &'a self,
        config_path: &'a Path,
        room: &'a str,
        prepared: &'a Value,
    ) -> CoordFuture<'a, Result<Value, Error>> {
        Box::pin(async move {
            let coord = agent_api::coord::OperatorCoord::open(config_path)?;
            let prepared: agent_api::coord::PreparedMessage =
                serde_json::from_value(prepared.clone())?;
            coord
                .publish_prepared(room, &prepared)
                .await
                .map_err(Into::into)
        })
    }

    fn shutdown(&self) -> CoordFuture<'_, ()> {
        Box::pin(async move {
            self.client.shutdown().await;
        })
    }
}

/// Construct the production [`CoordRuntimePort`] backed by `CoordClient` and
/// `peer_support::diagnostics::Retention`.
pub fn coord(config: &Config) -> Arc<dyn CoordRuntimePort> {
    Arc::new(CoordRuntimeHandle::new(config))
}

/// Production [`ProxyLifecycle`] layering Coord work recovery, federation, and
/// outbox delivery above `safeyolo_host_lifecycle::HostProxyLifecycle`.
#[derive(Default)]
pub struct CoordProxyLifecycle {
    inner: HostProxyLifecycle,
    coord_delivery: Option<agent_api::coord::outbox::Delivery>,
    coord_federation: Option<agent_api::coord::federation::Running>,
}

impl ProxyLifecycle for CoordProxyLifecycle {
    fn recover_work(&self, state: &RuntimeState) {
        coord_rooms::work::automatic::recover(state);
    }

    fn start_background(&mut self, state: &RuntimeState) -> Result<(), Error> {
        self.coord_federation = agent_api::coord::federation::Running::start(state.clone());
        let runtime = state.read().map_err(|_| "runtime read lock poisoned")?;
        let client = coord_client(&runtime).clone();
        self.coord_delivery = agent_api::coord::outbox::Delivery::start(
            client,
            runtime.audit().clone(),
            state.clone(),
        );
        Ok(())
    }

    fn reconcile_catalogues(&self, state: &RuntimeState) -> Result<bool, Error> {
        self.inner.reconcile_catalogues(state)
    }

    fn poll_feeds(&mut self, root: PathBuf) -> LifecycleFuture<'_> {
        self.inner.poll_feeds(root)
    }

    fn reset_feed_refresh(&mut self) {
        self.inner.reset_feed_refresh();
    }

    fn poll_signals(
        &mut self,
        root: PathBuf,
        state: RuntimeState,
        ingress_status: Value,
    ) -> LifecycleFuture<'_> {
        self.inner.poll_signals(root, state, ingress_status)
    }

    fn poll_scheduled(&mut self, state: RuntimeState) -> LifecycleFuture<'_> {
        self.inner.poll_scheduled(state)
    }

    fn reset_signal_follow(&mut self) {
        self.inner.reset_signal_follow();
    }

    fn stop_federation(&mut self) {
        self.coord_federation.take();
    }

    fn cleanup_job_templates(
        &mut self,
        native_config_path: Option<PathBuf>,
    ) -> LifecycleFuture<'_> {
        self.inner.cleanup_job_templates(native_config_path)
    }

    fn stop_coord_delivery(&mut self) -> LifecycleFuture<'_> {
        Box::pin(async move {
            if let Some(delivery) = self.coord_delivery.take() {
                delivery.stop().await;
            }
        })
    }

    fn shutdown_presentations(&mut self) -> LifecycleFuture<'_> {
        self.inner.shutdown_presentations()
    }

    fn abort_presentations(&mut self) {
        self.inner.abort_presentations();
    }

    #[cfg(all(test, target_os = "linux"))]
    fn has_coord_delivery(&self) -> bool {
        self.coord_delivery.is_some()
    }
}

/// Construct the full production [`ProxyLifecycle`] including Coord background
/// recovery, federation, and outbox delivery.
pub fn default_lifecycle() -> Box<dyn ProxyLifecycle> {
    Box::new(CoordProxyLifecycle::default())
}

#[cfg(test)]
pub(crate) async fn start_proxy(config: Config) -> Result<safeyolo_proxy::Proxy, Error> {
    safeyolo_http_proxy::start_proxy(config).await
}

#[cfg(test)]
pub(crate) async fn start_proxy_with_local_coord(
    config: Config,
) -> Result<test_proxy::Proxy, Error> {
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
            _runtime: Arc<Runtime>,
            _state: RuntimeState,
            _identity: safeyolo_proxy::ConnectionIdentity,
            _request: hyper::Request<hyper::body::Incoming>,
            _upgrades: safeyolo_proxy::UpgradeTasks,
        ) -> safeyolo_proxy::http_support::RequestFuture {
            Box::pin(async { unreachable!("noop HTTP handler in coord unit test") })
        }
    }
    let coord = crate::coord(&config);
    let inner = safeyolo_proxy::Proxy::start_with_ports(
        config,
        safeyolo_admin_api::route,
        Arc::new(NoopHttp),
        coord,
        crate::default_lifecycle(),
        safeyolo_host_lifecycle::default_outcomes(),
        safeyolo_jobs_signals::default_jobs(),
    )
    .await?;
    Ok(test_proxy::Proxy::from_inner(inner))
}

#[cfg(test)]
#[path = "../component-tests/http-proxy.rs"]
mod test_proxy;
#[cfg(test)]
pub(crate) use test_proxy::Proxy;

#[cfg(test)]
#[path = "coord_runtime/jobs_tests.rs"]
pub mod jobs;

#[cfg(all(test, target_os = "linux"))]
mod coord_delivery_tests {
    use super::*;
    use serde_json::json;
    use std::path::Path;

    fn config(directory: &Path, sink: &Path) -> Config {
        let policy = directory.join("policy.json");
        std::fs::write(&policy, "{}").unwrap();
        serde_json::from_value(json!({
            "listeners":[{"agent_id":"alice","socket_path":directory.join("alice.sock")}],
            "policy_file":policy,"data_dir":directory.join("data"),"flow_store_enabled":false,"audit_log_path":sink,"readiness_file":directory.join("ready"),
        }))
        .unwrap()
    }

    #[test]
    fn coord_delivery_requires_an_explicit_namespace() {
        const CHILD: &str = "SAFEYOLO_COORD_DELIVERY_TEST_DIRECTORY";
        if let Some(directory) = std::env::var_os(CHILD) {
            let directory = Path::new(&directory);
            let executor = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            executor.block_on(async {
                let proxy =
                    start_proxy_with_local_coord(config(directory, &directory.join("audit.jsonl")))
                        .await
                        .unwrap();
                assert!(!proxy.has_coord_delivery());
                proxy.shutdown().await;
                unsafe {
                    std::env::set_var("SAFEYOLO_COORD_DATA_DIR", directory.join("selected-coord"));
                }
                let proxy =
                    start_proxy_with_local_coord(config(directory, &directory.join("audit.jsonl")))
                        .await
                        .unwrap();
                assert!(proxy.has_coord_delivery());
                proxy.shutdown().await;
                assert!(!directory.join("selected-coord/v0.db").exists());
            });
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "coord_delivery_tests::coord_delivery_requires_an_explicit_namespace",
                "--nocapture",
            ])
            .env(CHILD, directory.path())
            .env("SAFEYOLO_DATA_DIR", directory.path().join("data"))
            .env(
                "SAFEYOLO_LOG_PATH",
                directory.path().join("unused-fallback.jsonl"),
            )
            .env_remove("SAFEYOLO_AUDIT_QUEUE_MAX")
            .env_remove("SAFEYOLO_COORD_DATA_DIR")
            .env_remove("SAFEYOLO_LOG_MAX_MB")
            .env_remove("SAFEYOLO_LOG_BACKUPS")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "owned child failed: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!directory.path().join("ready").exists());
        assert!(!directory.path().join("alice.sock").exists());
        assert!(!directory.path().join("unused-fallback.jsonl").exists());
    }
}
