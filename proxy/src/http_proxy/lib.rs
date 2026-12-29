//! HTTP forwarding above the shared proxy runtime.
use http_support::{security_indicators, tls_identity};
pub(crate) use safeyolo_proxy::*;
mod http;
pub mod ignored_host_logger;
#[doc(hidden)]
pub mod provider_stream;
#[doc(hidden)]
pub mod request_headers;
/// Development WS message relay. Each writer owns its compression dictionary.
/// Queues retain at most one complete spooled message in each direction. A
/// close stops admission; writers finish an active frame before sending close.
mod websocket_relay;

/// Start the proxy with the HTTP data plane and authenticated admin routes.
pub async fn start_proxy(config: Config) -> Result<safeyolo_proxy::Proxy, Error> {
    safeyolo_proxy::Proxy::start_with_handlers(config, safeyolo_admin_api::route, http::handler())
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
