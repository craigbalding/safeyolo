//! Thin composition root assembling the HTTP data plane, authenticated admin
//! routes, and standalone domain ports into a running `safeyolo_proxy::Proxy`.

use std::sync::Arc;

use safeyolo_proxy::{
    Config, Error, Proxy,
    approvals::outcome_port::{ApprovalOutcomePort, CompositeApprovalOutcomes},
    proxy_lifecycle::{CompositeLifecycle, ProxyLifecycle},
};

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
