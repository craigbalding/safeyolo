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
    fn recover_work(&self, _state: &RuntimeState) {}

    /// Start background Coord federation and outbox delivery after readiness is written.
    fn start_background(&mut self, _state: &RuntimeState) -> Result<(), Error> {
        Ok(())
    }

    /// Reconcile host-execution catalogues on each policy-watcher poll.
    fn reconcile_catalogues(&self, _state: &RuntimeState) -> Result<bool, Error> {
        Ok(false)
    }

    /// Poll managed policy-feed refresh for the configured native policy root.
    fn poll_feeds(&mut self, _root: PathBuf) -> LifecycleFuture<'_> {
        Box::pin(async {})
    }

    /// Reset managed policy-feed refresh state when the policy file changes or shutdown begins.
    fn reset_feed_refresh(&mut self) {}

    /// Poll signal reconciliation for the configured native policy root.
    fn poll_signals(
        &mut self,
        _root: PathBuf,
        _state: RuntimeState,
        _ingress_status: Value,
    ) -> LifecycleFuture<'_> {
        Box::pin(async {})
    }

    /// Poll scheduled worker lifecycle and job schedules for a native product instance.
    fn poll_scheduled(&mut self, _state: RuntimeState) -> LifecycleFuture<'_> {
        Box::pin(async {})
    }

    /// Reset signal follower state when the policy file changes or shutdown begins.
    fn reset_signal_follow(&mut self) {}

    /// Stop Coord federation after service-mutation admission closes.
    fn stop_federation(&mut self) {}

    /// Clear Hyperlight job templates after policy check tasks drain.
    fn cleanup_job_templates(
        &mut self,
        _native_config_path: Option<PathBuf>,
    ) -> LifecycleFuture<'_> {
        Box::pin(async {})
    }

    /// Stop Coord outbox delivery after `coord.shutdown()` completes.
    fn stop_coord_delivery(&mut self) -> LifecycleFuture<'_> {
        Box::pin(async {})
    }

    /// Shut down desktop presentations after the audit writer stops.
    fn shutdown_presentations(&mut self) -> LifecycleFuture<'_> {
        Box::pin(async {})
    }

    /// Best-effort synchronous presentation abort on `Proxy::drop`.
    fn abort_presentations(&mut self) {}

    #[cfg(all(any(test, feature = "runtime-tests"), target_os = "linux"))]
    fn has_coord_delivery(&self) -> bool {
        false
    }
}

/// Flat ordered composite dispatching each [`ProxyLifecycle`] hook across all
/// registered parts without nested crate-to-crate wrapper structs.
#[derive(Default)]
pub struct CompositeLifecycle {
    parts: Vec<Box<dyn ProxyLifecycle>>,
}

impl CompositeLifecycle {
    pub fn new(parts: Vec<Box<dyn ProxyLifecycle>>) -> Self {
        Self { parts }
    }
}

impl ProxyLifecycle for CompositeLifecycle {
    fn recover_work(&self, state: &RuntimeState) {
        for part in &self.parts {
            part.recover_work(state);
        }
    }

    fn start_background(&mut self, state: &RuntimeState) -> Result<(), Error> {
        for part in &mut self.parts {
            part.start_background(state)?;
        }
        Ok(())
    }

    fn reconcile_catalogues(&self, state: &RuntimeState) -> Result<bool, Error> {
        let mut changed = false;
        for part in &self.parts {
            changed |= part.reconcile_catalogues(state)?;
        }
        Ok(changed)
    }

    fn poll_feeds(&mut self, root: PathBuf) -> LifecycleFuture<'_> {
        Box::pin(async move {
            let Some((last, rest)) = self.parts.split_last_mut() else {
                return;
            };
            for part in rest {
                part.poll_feeds(root.clone()).await;
            }
            last.poll_feeds(root).await;
        })
    }

    fn reset_feed_refresh(&mut self) {
        for part in &mut self.parts {
            part.reset_feed_refresh();
        }
    }

    fn poll_signals(
        &mut self,
        root: PathBuf,
        state: RuntimeState,
        ingress_status: Value,
    ) -> LifecycleFuture<'_> {
        Box::pin(async move {
            let Some((last, rest)) = self.parts.split_last_mut() else {
                return;
            };
            for part in rest {
                part.poll_signals(root.clone(), state.clone(), ingress_status.clone())
                    .await;
            }
            last.poll_signals(root, state, ingress_status).await;
        })
    }

    fn poll_scheduled(&mut self, state: RuntimeState) -> LifecycleFuture<'_> {
        Box::pin(async move {
            let Some((last, rest)) = self.parts.split_last_mut() else {
                return;
            };
            for part in rest {
                part.poll_scheduled(state.clone()).await;
            }
            last.poll_scheduled(state).await;
        })
    }

    fn reset_signal_follow(&mut self) {
        for part in &mut self.parts {
            part.reset_signal_follow();
        }
    }

    fn stop_federation(&mut self) {
        for part in &mut self.parts {
            part.stop_federation();
        }
    }

    fn cleanup_job_templates(
        &mut self,
        native_config_path: Option<PathBuf>,
    ) -> LifecycleFuture<'_> {
        Box::pin(async move {
            let Some((last, rest)) = self.parts.split_last_mut() else {
                return;
            };
            for part in rest {
                part.cleanup_job_templates(native_config_path.clone()).await;
            }
            last.cleanup_job_templates(native_config_path).await;
        })
    }

    fn stop_coord_delivery(&mut self) -> LifecycleFuture<'_> {
        Box::pin(async move {
            for part in &mut self.parts {
                part.stop_coord_delivery().await;
            }
        })
    }

    fn shutdown_presentations(&mut self) -> LifecycleFuture<'_> {
        Box::pin(async move {
            for part in &mut self.parts {
                part.shutdown_presentations().await;
            }
        })
    }

    fn abort_presentations(&mut self) {
        for part in &mut self.parts {
            part.abort_presentations();
        }
    }

    #[cfg(all(any(test, feature = "runtime-tests"), target_os = "linux"))]
    fn has_coord_delivery(&self) -> bool {
        self.parts.iter().any(|part| part.has_coord_delivery())
    }
}

/// Core runtime lifecycle no-op base. Composition roots combine standalone
/// implementations from `safeyolo-coord-runtime`, `safeyolo-host-lifecycle`,
/// and `safeyolo-jobs-signals` using [`CompositeLifecycle`].
#[derive(Default)]
pub struct RuntimeLifecycle;

impl ProxyLifecycle for RuntimeLifecycle {}

/// Construct the core non-Coord [`ProxyLifecycle`] implementation.
pub fn default_lifecycle() -> Box<dyn ProxyLifecycle> {
    Box::new(RuntimeLifecycle)
}

/// No-op [`ProxyLifecycle`] for isolated runtime tests that do not exercise
/// Coord, Signals, Scheduled Lifecycle, Jobs, or Desktop Presentation.
#[derive(Default)]
pub struct NoopProxyLifecycle;

impl ProxyLifecycle for NoopProxyLifecycle {}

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
        fn poll_feeds(&mut self, _root: PathBuf) -> LifecycleFuture<'_> {
            self.events.lock().unwrap().push("poll_feeds");
            Box::pin(async {})
        }
        fn reset_feed_refresh(&mut self) {
            self.events.lock().unwrap().push("reset_feed_refresh");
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
            crate::test_handlers::admin_router,
            crate::test_handlers::http_handler(),
            crate::coord_support::noop_coord(),
            Box::new(RecordingLifecycle {
                events: events.clone(),
                fail_start_background: false,
                fail_reconcile: false,
            }),
            crate::approvals::outcome_port::default_outcomes(),
            crate::jobs::default_jobs(),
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
                "poll_feeds",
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
                "poll_feeds",
                "poll_signals",
                "poll_scheduled",
                "reset_feed_refresh",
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
                "poll_feeds",
                "poll_signals",
                "poll_scheduled",
                "reset_feed_refresh",
                "reset_signal_follow",
                "reset_feed_refresh",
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
            crate::test_handlers::admin_router,
            crate::test_handlers::http_handler(),
            crate::coord_support::noop_coord(),
            Box::new(RecordingLifecycle {
                events: start_events.clone(),
                fail_start_background: true,
                fail_reconcile: false,
            }),
            crate::approvals::outcome_port::default_outcomes(),
            crate::jobs::default_jobs(),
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
            crate::test_handlers::admin_router,
            crate::test_handlers::http_handler(),
            crate::coord_support::noop_coord(),
            Box::new(RecordingLifecycle {
                events: reconcile_events.clone(),
                fail_start_background: false,
                fail_reconcile: true,
            }),
            crate::approvals::outcome_port::default_outcomes(),
            crate::jobs::default_jobs(),
        )
        .await
        .unwrap();
        let err = proxy.reload_policy_if_changed().await.unwrap_err();
        assert!(err.to_string().contains("catalogue reconcile failed"));
        // Feeds, signals, and scheduled polling still ran around the catalogue failure.
        assert!(reconcile_events.lock().unwrap().contains(&"poll_feeds"));
        assert!(reconcile_events.lock().unwrap().contains(&"poll_signals"));
        assert!(reconcile_events.lock().unwrap().contains(&"poll_scheduled"));
        proxy.shutdown().await;
    }

    struct LabeledLifecycle {
        label: &'static str,
        events: Arc<Mutex<Vec<(&'static str, &'static str)>>>,
        reconcile_result: Result<bool, &'static str>,
        fail_start_background: bool,
        #[cfg(all(any(test, feature = "runtime-tests"), target_os = "linux"))]
        has_coord_delivery: bool,
    }

    impl ProxyLifecycle for LabeledLifecycle {
        fn recover_work(&self, _state: &RuntimeState) {
            self.events
                .lock()
                .unwrap()
                .push((self.label, "recover_work"));
        }
        fn start_background(&mut self, _state: &RuntimeState) -> Result<(), Error> {
            self.events
                .lock()
                .unwrap()
                .push((self.label, "start_background"));
            if self.fail_start_background {
                return Err(format!("{} start failed", self.label).into());
            }
            Ok(())
        }
        fn reconcile_catalogues(&self, _state: &RuntimeState) -> Result<bool, Error> {
            self.events
                .lock()
                .unwrap()
                .push((self.label, "reconcile_catalogues"));
            self.reconcile_result.map_err(Into::into)
        }
        fn poll_feeds(&mut self, _root: PathBuf) -> LifecycleFuture<'_> {
            self.events.lock().unwrap().push((self.label, "poll_feeds"));
            Box::pin(async {})
        }
        fn poll_signals(
            &mut self,
            _root: PathBuf,
            _state: RuntimeState,
            _ingress_status: Value,
        ) -> LifecycleFuture<'_> {
            self.events
                .lock()
                .unwrap()
                .push((self.label, "poll_signals"));
            Box::pin(async {})
        }
        fn poll_scheduled(&mut self, _state: RuntimeState) -> LifecycleFuture<'_> {
            self.events
                .lock()
                .unwrap()
                .push((self.label, "poll_scheduled"));
            Box::pin(async {})
        }
        fn cleanup_job_templates(
            &mut self,
            _native_config_path: Option<PathBuf>,
        ) -> LifecycleFuture<'_> {
            self.events
                .lock()
                .unwrap()
                .push((self.label, "cleanup_job_templates"));
            Box::pin(async {})
        }
        fn stop_coord_delivery(&mut self) -> LifecycleFuture<'_> {
            self.events
                .lock()
                .unwrap()
                .push((self.label, "stop_coord_delivery"));
            Box::pin(async {})
        }
        fn shutdown_presentations(&mut self) -> LifecycleFuture<'_> {
            self.events
                .lock()
                .unwrap()
                .push((self.label, "shutdown_presentations"));
            Box::pin(async {})
        }
        #[cfg(all(any(test, feature = "runtime-tests"), target_os = "linux"))]
        fn has_coord_delivery(&self) -> bool {
            self.has_coord_delivery
        }
    }

    #[tokio::test]
    async fn composite_lifecycle_orders_parts_accumulates_reconcile_and_propagates_errors() {
        let dir = tempfile::tempdir().unwrap();
        let policy = dir.path().join("policy.toml");
        std::fs::write(&policy, "[agents]\n").unwrap();
        let config = test_config(dir.path(), policy);
        let proxy = crate::Proxy::start_with_ports(
            config,
            crate::test_handlers::admin_router,
            crate::test_handlers::http_handler(),
            crate::coord_support::noop_coord(),
            Box::new(NoopProxyLifecycle),
            crate::approvals::outcome_port::default_outcomes(),
            crate::jobs::default_jobs(),
        )
        .await
        .unwrap();
        let state = proxy.runtime_for_test();

        let events = Arc::new(Mutex::new(Vec::new()));
        let mut composite = CompositeLifecycle::new(vec![
            Box::new(LabeledLifecycle {
                label: "first",
                events: events.clone(),
                reconcile_result: Ok(true),
                fail_start_background: false,
                #[cfg(all(any(test, feature = "runtime-tests"), target_os = "linux"))]
                has_coord_delivery: false,
            }),
            Box::new(LabeledLifecycle {
                label: "second",
                events: events.clone(),
                reconcile_result: Ok(false),
                fail_start_background: false,
                #[cfg(all(any(test, feature = "runtime-tests"), target_os = "linux"))]
                has_coord_delivery: true,
            }),
        ]);
        // reconcile_catalogues must OR-accumulate without short-circuiting on first Ok(true).
        assert!(composite.reconcile_catalogues(&state).unwrap());
        composite.poll_feeds(dir.path().to_owned()).await;
        composite
            .poll_signals(dir.path().to_owned(), state.clone(), Value::Null)
            .await;
        composite.poll_scheduled(state.clone()).await;
        composite.cleanup_job_templates(None).await;
        composite.stop_coord_delivery().await;
        composite.shutdown_presentations().await;
        #[cfg(all(any(test, feature = "runtime-tests"), target_os = "linux"))]
        assert!(composite.has_coord_delivery());
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                ("first", "reconcile_catalogues"),
                ("second", "reconcile_catalogues"),
                ("first", "poll_feeds"),
                ("second", "poll_feeds"),
                ("first", "poll_signals"),
                ("second", "poll_signals"),
                ("first", "poll_scheduled"),
                ("second", "poll_scheduled"),
                ("first", "cleanup_job_templates"),
                ("second", "cleanup_job_templates"),
                ("first", "stop_coord_delivery"),
                ("second", "stop_coord_delivery"),
                ("first", "shutdown_presentations"),
                ("second", "shutdown_presentations"),
            ]
        );

        let err_events = Arc::new(Mutex::new(Vec::new()));
        let mut failing_start = CompositeLifecycle::new(vec![
            Box::new(LabeledLifecycle {
                label: "first",
                events: err_events.clone(),
                reconcile_result: Ok(false),
                fail_start_background: true,
                #[cfg(all(any(test, feature = "runtime-tests"), target_os = "linux"))]
                has_coord_delivery: false,
            }),
            Box::new(LabeledLifecycle {
                label: "second",
                events: err_events.clone(),
                reconcile_result: Err("second reconcile failed"),
                fail_start_background: false,
                #[cfg(all(any(test, feature = "runtime-tests"), target_os = "linux"))]
                has_coord_delivery: false,
            }),
        ]);
        let start_err = failing_start.start_background(&state).unwrap_err();
        assert!(start_err.to_string().contains("first start failed"));
        // start_background short-circuits on error.
        assert_eq!(
            *err_events.lock().unwrap(),
            vec![("first", "start_background")]
        );
        let reconcile_err = failing_start.reconcile_catalogues(&state).unwrap_err();
        assert!(
            reconcile_err
                .to_string()
                .contains("second reconcile failed")
        );
        #[cfg(all(any(test, feature = "runtime-tests"), target_os = "linux"))]
        assert!(!failing_start.has_coord_delivery());

        proxy.shutdown().await;
    }
}
