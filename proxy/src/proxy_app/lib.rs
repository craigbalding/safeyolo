//! Thin composition root assembling the HTTP data plane, authenticated admin
//! routes, and standalone domain ports into a running `safeyolo_proxy::Proxy`.

use std::{
    future::Future,
    path::Path,
    pin::Pin,
    sync::{Arc, OnceLock},
};

use safeyolo_proxy::{
    Config, Error, Proxy,
    approvals::outcome_port::{ApprovalOutcomePort, CompositeApprovalOutcomes},
    host_lifecycle::PolicySource,
    proxy_lifecycle::{CompositeLifecycle, ProxyLifecycle},
};
use serde_json::Value;

fn signals_before_work<'a>(
    root: &'a Path,
    agent: &'a str,
    source: PolicySource<'a>,
) -> Pin<Box<dyn Future<Output = Result<(), Error>> + Send + 'a>> {
    Box::pin(safeyolo_jobs_signals::signals::before_work(
        root, agent, source,
    ))
}

fn prepare_first_use_feed<'a>(
    root: &'a Path,
    name: &'a str,
    expected: &'a str,
) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + 'a>> {
    Box::pin(safeyolo_jobs_signals::policy_feeds::prepare_first_use(
        root, name, expected,
    ))
}

/// Wire `safeyolo-jobs-signals` startup maintenance and first-use feed hooks
/// into `safeyolo-host-lifecycle`. Idempotent across repeated calls.
pub fn install_hooks() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        safeyolo_host_lifecycle::install_signals_and_feed_hooks(
            safeyolo_host_lifecycle::SignalsAndFeedHooks {
                stage_startup: safeyolo_jobs_signals::signals::stage_startup,
                before_work: signals_before_work,
                first_use_source: safeyolo_jobs_signals::policy_feeds::first_use_source,
                prepare_first_use: prepare_first_use_feed,
            },
        );
    });
}

/// Compose the production [`ProxyLifecycle`] from standalone layer lifecycles.
///
/// Order keeps `HostProxyLifecycle` ahead of `JobsSignalsLifecycle` so
/// `poll_scheduled` polls worker lifecycle before job schedules.
pub fn default_lifecycle() -> Box<dyn ProxyLifecycle> {
    Box::new(CompositeLifecycle::new(vec![
        safeyolo_coord_runtime::default_lifecycle(),
        safeyolo_host_lifecycle::default_lifecycle(),
        safeyolo_jobs_signals::default_lifecycle(),
    ]))
}

/// Compose the production [`ApprovalOutcomePort`] with explicit typed slots.
pub fn default_outcomes() -> Arc<dyn ApprovalOutcomePort> {
    Arc::new(
        CompositeApprovalOutcomes::new()
            .with_signals(safeyolo_jobs_signals::default_outcomes())
            .with_operator_actions(safeyolo_host_lifecycle::default_outcomes()),
    )
}

/// Start the proxy with the HTTP data plane, authenticated admin routes, and
/// composed domain ports.
pub async fn start_proxy(config: Config) -> Result<Proxy, Error> {
    install_hooks();
    let coord = safeyolo_coord_runtime::coord(&config);
    Proxy::start_with_ports(
        config,
        safeyolo_admin_api::route,
        safeyolo_http_proxy::handler(),
        coord,
        default_lifecycle(),
        default_outcomes(),
        safeyolo_jobs_signals::default_jobs(),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_ports_compose_without_panicking() {
        let _lifecycle = default_lifecycle();
        let outcomes = default_outcomes();
        assert_eq!(
            outcomes.classify_operator_action(&serde_json::json!("desktop.present")),
            safeyolo_proxy::approvals::outcome_port::OperatorActionKind::DesktopPresent
        );
    }
}
