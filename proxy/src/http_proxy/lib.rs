//! HTTP forwarding above the shared proxy runtime.
use http_support::{security_indicators, tls_identity, websocket_relay};
pub(crate) use safeyolo_proxy::*;
mod http;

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
#[path = "../../tests/test_owned_endpoint/mod.rs"]
mod test_owned_endpoint;
