//! Concrete proxy lifecycle port for higher-layer background tasks and cleanup.
//!
//! `Proxy` drives startup recovery, periodic reconciliation, identity
//! revocation, and ordered shutdown through [`ProxyLifecycle`] instead of
//! instantiating Coord, Signals, Scheduled Lifecycle, Jobs, Host Execution, or
//! Desktop Presentation directly.

use std::{future::Future, path::PathBuf, pin::Pin};

use serde_json::Value;

use crate::{Error, RuntimeState};

pub type LifecycleFuture<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

/// Concrete lifecycle operations owned above the core proxy runtime.
pub trait ProxyLifecycle: Send + Sync {
    /// Recover interrupted automatic work before agent listeners commit.
    fn recover_work(&self, state: &RuntimeState);

    /// Start background Coord federation and outbox delivery after readiness is written.
    fn start_background(&mut self, state: &RuntimeState) -> Result<(), Error>;

    /// Reconcile host-execution catalogues on each policy-watcher poll.
    fn reconcile_catalogues(&self, state: &RuntimeState) -> Result<bool, Error>;

    /// Poll signal reconciliation for the configured native policy root.
    fn poll_signals(
        &mut self,
        root: PathBuf,
        state: RuntimeState,
        ingress_status: Value,
    ) -> LifecycleFuture<'_>;

    /// Poll scheduled worker lifecycle and job schedules for a native product instance.
    fn poll_scheduled(&mut self, state: RuntimeState) -> LifecycleFuture<'_>;

    /// Reset signal follower state when the policy file changes or shutdown begins.
    fn reset_signal_follow(&mut self);

    /// Stop Coord federation after service-mutation admission closes.
    fn stop_federation(&mut self);

    /// Clear Hyperlight job templates after policy check tasks drain.
    fn cleanup_job_templates(&mut self, native_config_path: Option<PathBuf>)
    -> LifecycleFuture<'_>;

    /// Stop Coord outbox delivery after `coord.shutdown()` completes.
    fn stop_coord_delivery(&mut self) -> LifecycleFuture<'_>;

    /// Shut down desktop presentations after the audit writer stops.
    fn shutdown_presentations(&mut self) -> LifecycleFuture<'_>;

    /// Best-effort synchronous presentation abort on `Proxy::drop`.
    fn abort_presentations(&mut self);

    #[cfg(all(test, target_os = "linux"))]
    fn has_coord_delivery(&self) -> bool {
        false
    }
}

/// Default production lifecycle wiring for `Proxy`.
#[derive(Default)]
pub struct RuntimeLifecycle {
    coord_delivery: Option<crate::agent_api::coord::outbox::Delivery>,
    coord_federation: Option<crate::agent_api::coord::federation::Running>,
    signal_follow: crate::signals::Follow,
    lifecycle_follow: crate::host_lifecycle::scheduled::Follow,
    job_schedule_follow: crate::jobs::scheduled::Follow,
}

impl ProxyLifecycle for RuntimeLifecycle {
    fn recover_work(&self, state: &RuntimeState) {
        crate::coord_rooms::work::automatic::recover(state);
    }

    fn start_background(&mut self, state: &RuntimeState) -> Result<(), Error> {
        self.coord_federation = crate::agent_api::coord::federation::Running::start(state.clone());
        let runtime = state.read().map_err(|_| "runtime read lock poisoned")?;
        self.coord_delivery = crate::agent_api::coord::outbox::Delivery::start(
            runtime.coord.clone(),
            runtime.audit.clone(),
            state.clone(),
        );
        Ok(())
    }

    fn reconcile_catalogues(&self, state: &RuntimeState) -> Result<bool, Error> {
        crate::host_execution::reconcile_catalogues(state)
    }

    fn poll_signals(
        &mut self,
        root: PathBuf,
        state: RuntimeState,
        ingress_status: Value,
    ) -> LifecycleFuture<'_> {
        Box::pin(async move {
            if let Err(error) = self.signal_follow.poll(root, state, ingress_status).await {
                eprintln!("Signal reconciliation: {error}");
            }
        })
    }

    fn poll_scheduled(&mut self, state: RuntimeState) -> LifecycleFuture<'_> {
        Box::pin(async move {
            if let Err(error) = self.lifecycle_follow.poll(state.clone()).await {
                eprintln!("Worker lifecycle: {error}");
            }
            if let Err(error) = self.job_schedule_follow.poll(state).await {
                eprintln!("Job schedules: {error}");
            }
        })
    }

    fn reset_signal_follow(&mut self) {
        self.signal_follow = crate::signals::Follow::default();
    }

    fn stop_federation(&mut self) {
        self.coord_federation.take();
    }

    fn cleanup_job_templates(
        &mut self,
        native_config_path: Option<PathBuf>,
    ) -> LifecycleFuture<'_> {
        Box::pin(async move {
            let Some(config) = native_config_path else {
                return;
            };
            match tokio::task::spawn_blocking(move || {
                crate::jobs::clear_hyperlight_templates(&config)
            })
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(error)) => eprintln!("Hyperlight template cleanup failed: {error}"),
                Err(error) => eprintln!("Hyperlight template cleanup task failed: {error}"),
            }
        })
    }

    fn stop_coord_delivery(&mut self) -> LifecycleFuture<'_> {
        Box::pin(async move {
            if let Some(delivery) = self.coord_delivery.take() {
                delivery.stop().await;
            }
        })
    }

    fn shutdown_presentations(&mut self) -> LifecycleFuture<'_> {
        Box::pin(async move {
            crate::desktop_present::shutdown().await;
        })
    }

    fn abort_presentations(&mut self) {
        crate::desktop_present::abort();
    }

    #[cfg(all(test, target_os = "linux"))]
    fn has_coord_delivery(&self) -> bool {
        self.coord_delivery.is_some()
    }
}

/// Construct the default production [`ProxyLifecycle`] implementation.
pub fn default_lifecycle() -> Box<dyn ProxyLifecycle> {
    Box::new(RuntimeLifecycle::default())
}

/// No-op [`ProxyLifecycle`] for isolated runtime tests that do not exercise
/// Coord, Signals, Scheduled Lifecycle, Jobs, or Desktop Presentation.
#[derive(Default)]
pub struct NoopProxyLifecycle;

impl ProxyLifecycle for NoopProxyLifecycle {
    fn recover_work(&self, _state: &RuntimeState) {}
    fn start_background(&mut self, _state: &RuntimeState) -> Result<(), Error> {
        Ok(())
    }
    fn reconcile_catalogues(&self, _state: &RuntimeState) -> Result<bool, Error> {
        Ok(false)
    }
    fn poll_signals(
        &mut self,
        _root: PathBuf,
        _state: RuntimeState,
        _ingress_status: Value,
    ) -> LifecycleFuture<'_> {
        Box::pin(async {})
    }
    fn poll_scheduled(&mut self, _state: RuntimeState) -> LifecycleFuture<'_> {
        Box::pin(async {})
    }
    fn reset_signal_follow(&mut self) {}
    fn stop_federation(&mut self) {}
    fn cleanup_job_templates(
        &mut self,
        _native_config_path: Option<PathBuf>,
    ) -> LifecycleFuture<'_> {
        Box::pin(async {})
    }
    fn stop_coord_delivery(&mut self) -> LifecycleFuture<'_> {
        Box::pin(async {})
    }
    fn shutdown_presentations(&mut self) -> LifecycleFuture<'_> {
        Box::pin(async {})
    }
    fn abort_presentations(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct RecordingLifecycle {
        events: Arc<Mutex<Vec<&'static str>>>,
        fail_start_background: bool,
        fail_reconcile: bool,
    }

    impl ProxyLifecycle for RecordingLifecycle {
        fn recover_work(&self, _state: &RuntimeState) {
            self.events.lock().unwrap().push("recover_work");
        }
        fn start_background(&mut self, _state: &RuntimeState) -> Result<(), Error> {
            self.events.lock().unwrap().push("start_background");
            if self.fail_start_background {
                return Err("background startup failed".into());
            }
            Ok(())
        }
        fn reconcile_catalogues(&self, _state: &RuntimeState) -> Result<bool, Error> {
            self.events.lock().unwrap().push("reconcile_catalogues");
            if self.fail_reconcile {
                return Err("catalogue reconcile failed".into());
            }
            Ok(false)
        }
        fn poll_signals(
            &mut self,
            _root: PathBuf,
            _state: RuntimeState,
            _ingress_status: Value,
        ) -> LifecycleFuture<'_> {
            self.events.lock().unwrap().push("poll_signals");
            Box::pin(async {})
        }
        fn poll_scheduled(&mut self, _state: RuntimeState) -> LifecycleFuture<'_> {
            self.events.lock().unwrap().push("poll_scheduled");
            Box::pin(async {})
        }
        fn reset_signal_follow(&mut self) {
            self.events.lock().unwrap().push("reset_signal_follow");
        }
        fn stop_federation(&mut self) {
            self.events.lock().unwrap().push("stop_federation");
        }
        fn cleanup_job_templates(
            &mut self,
            _native_config_path: Option<PathBuf>,
        ) -> LifecycleFuture<'_> {
            self.events.lock().unwrap().push("cleanup_job_templates");
            Box::pin(async {})
        }
        fn stop_coord_delivery(&mut self) -> LifecycleFuture<'_> {
            self.events.lock().unwrap().push("stop_coord_delivery");
            Box::pin(async {})
        }
        fn shutdown_presentations(&mut self) -> LifecycleFuture<'_> {
            self.events.lock().unwrap().push("shutdown_presentations");
            Box::pin(async {})
        }
        fn abort_presentations(&mut self) {
            self.events.lock().unwrap().push("abort_presentations");
        }
    }

    fn test_config(dir: &std::path::Path, policy: PathBuf) -> crate::Config {
        let mut config: crate::Config = serde_json::from_value(serde_json::json!({
            "native_product": true,
            "policy_file": policy,
            "data_dir": dir.join("data"),
            "listeners": [],
            "admin_port": 0,
            "readiness_file": dir.join("ready"),
            "audit_log_path": dir.join("audit.jsonl"),
            "flow_store_enabled": false,
            "circuit_breaker_enabled": false,
        }))
        .unwrap();
        config.native_config_dir = Some(dir.to_owned());
        config
    }

    #[tokio::test]
    async fn proxy_invokes_injected_lifecycle_hooks_in_startup_poll_and_shutdown_order() {
        let dir = tempfile::tempdir().unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let policy = dir.path().join("policy.toml");
        std::fs::write(&policy, "[agents]\n").unwrap();
        let config = test_config(dir.path(), policy);
        let mut proxy = crate::Proxy::start_with_ports(
            config.clone(),
            crate::admin_api::route,
            crate::http::handler(),
            Box::new(RecordingLifecycle {
                events: events.clone(),
                fail_start_background: false,
                fail_reconcile: false,
            }),
            crate::approvals::outcome_port::default_outcomes(),
        )
        .await
        .unwrap();
        assert_eq!(
            *events.lock().unwrap(),
            vec!["recover_work", "start_background"]
        );

        let changed = proxy.reload_policy_if_changed().await.unwrap();
        assert!(!changed);
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                "recover_work",
                "start_background",
                "reconcile_catalogues",
                "poll_signals",
                "poll_scheduled",
            ]
        );

        let second_policy = dir.path().join("policy-2.toml");
        std::fs::write(&second_policy, "[agents]\n").unwrap();
        let mut next_config = config;
        next_config.policy_file = Some(second_policy);
        proxy.reload(next_config).await.unwrap();
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                "recover_work",
                "start_background",
                "reconcile_catalogues",
                "poll_signals",
                "poll_scheduled",
                "reset_signal_follow",
            ]
        );

        proxy.shutdown().await;
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                "recover_work",
                "start_background",
                "reconcile_catalogues",
                "poll_signals",
                "poll_scheduled",
                "reset_signal_follow",
                "reset_signal_follow",
                "stop_federation",
                "cleanup_job_templates",
                "stop_coord_delivery",
                "shutdown_presentations",
                "abort_presentations",
            ]
        );
    }

    #[tokio::test]
    async fn proxy_propagates_lifecycle_start_and_reconcile_errors() {
        let dir = tempfile::tempdir().unwrap();
        let policy = dir.path().join("policy.toml");
        std::fs::write(&policy, "[agents]\n").unwrap();
        let config = test_config(dir.path(), policy);

        let start_events = Arc::new(Mutex::new(Vec::new()));
        let start_result = crate::Proxy::start_with_ports(
            config.clone(),
            crate::admin_api::route,
            crate::http::handler(),
            Box::new(RecordingLifecycle {
                events: start_events.clone(),
                fail_start_background: true,
                fail_reconcile: false,
            }),
            crate::approvals::outcome_port::default_outcomes(),
        )
        .await;
        let err = match start_result {
            Ok(_) => panic!("expected start_background error to propagate"),
            Err(error) => error,
        };
        assert!(err.to_string().contains("background startup failed"));
        // Drop runs on failed partial Proxy, clearing readiness and aborting presentations.
        assert!(!dir.path().join("ready").exists());
        assert!(
            start_events
                .lock()
                .unwrap()
                .contains(&"abort_presentations")
        );

        let reconcile_events = Arc::new(Mutex::new(Vec::new()));
        let mut proxy = crate::Proxy::start_with_ports(
            config,
            crate::admin_api::route,
            crate::http::handler(),
            Box::new(RecordingLifecycle {
                events: reconcile_events.clone(),
                fail_start_background: false,
                fail_reconcile: true,
            }),
            crate::approvals::outcome_port::default_outcomes(),
        )
        .await
        .unwrap();
        let err = proxy.reload_policy_if_changed().await.unwrap_err();
        assert!(err.to_string().contains("catalogue reconcile failed"));
        // Signals and scheduled polling still ran around the catalogue failure.
        assert!(reconcile_events.lock().unwrap().contains(&"poll_signals"));
        assert!(reconcile_events.lock().unwrap().contains(&"poll_scheduled"));
        proxy.shutdown().await;
    }
}
