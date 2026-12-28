//! HTTP forwarding above the shared proxy runtime.
pub(crate) use safeyolo_proxy::*;
mod http;

/// Start the proxy with HTTP handling and the selected authenticated admin router.
pub async fn start_proxy(config: Config) -> Result<safeyolo_proxy::Proxy, Error> {
    safeyolo_proxy::Proxy::start_with_handlers(config, safeyolo_admin_api::route, http::handler())
        .await
}

#[cfg(test)]
mod test_proxy;
#[cfg(test)]
use test_proxy::Proxy;
