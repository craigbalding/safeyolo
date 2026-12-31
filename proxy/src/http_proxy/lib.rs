//! HTTP forwarding above the shared proxy runtime.
use http_support::{security_indicators, tls_identity, websocket_relay};
pub(crate) use safeyolo_coord_runtime::agent_api;
pub(crate) use safeyolo_proxy::*;
mod http;
pub mod ignored_host_logger;
#[doc(hidden)]
pub mod provider_stream;
#[doc(hidden)]
pub mod request_headers;

/// Start the proxy with the HTTP data plane, authenticated admin routes, and domain ports.
pub async fn start_proxy(config: Config) -> Result<safeyolo_proxy::Proxy, Error> {
    let coord = safeyolo_coord_runtime::coord(&config);
    safeyolo_proxy::Proxy::start_with_ports(
        config,
        safeyolo_admin_api::route,
        http::handler(),
        coord,
        safeyolo_coord_runtime::default_lifecycle(),
        safeyolo_proxy::approvals::outcome_port::default_outcomes(),
    )
    .await
}

#[cfg(test)]
#[path = "../../component-tests/http-proxy.rs"]
mod test_proxy;
#[cfg(test)]
use test_proxy::Proxy;

#[cfg(test)]
#[path = "../test_owned_endpoint.rs"]
mod test_owned_endpoint;

#[cfg(test)]
use safeyolo_admin_api as admin_api;
#[cfg(test)]
use serde_json::{Value, json};
#[cfg(test)]
use std::{path::Path, sync::Arc, time::Duration};
#[cfg(test)]
use tokio::net::UnixStream;

#[cfg(test)]
#[path = "admin_listener_tests.rs"]
mod admin_listener;

#[cfg(test)]
#[path = "../flow_runtime_tests.rs"]
mod flow_runtime_tests;

#[cfg(test)]
#[path = "../service_catalog_tests.rs"]
mod service_catalog_tests;

#[cfg(test)]
#[path = "external_ingress_tests.rs"]
mod external_ingress;

#[cfg(all(test, target_os = "linux"))]
#[path = "host_execution_tests.rs"]
mod host_execution;
