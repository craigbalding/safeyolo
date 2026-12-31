//! HTTP forwarding above the shared proxy runtime.
use http_support::{security_indicators, tls_identity, websocket_relay};
pub(crate) use safeyolo_proxy::*;
mod http;
pub mod ignored_host_logger;
#[doc(hidden)]
pub mod provider_stream;
#[doc(hidden)]
pub mod request_headers;

/// Start the proxy with the HTTP data plane, authenticated admin routes, and domain ports.
pub async fn start_proxy(config: Config) -> Result<safeyolo_proxy::Proxy, Error> {
    safeyolo_proxy::Proxy::start_with_ports(
        config,
        safeyolo_admin_api::route,
        http::handler(),
        safeyolo_proxy::proxy_lifecycle::default_lifecycle(),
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
