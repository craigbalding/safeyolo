//! Authenticated admin HTTP routes above the proxy runtime.
#[path = "api.rs"]
pub mod admin_api;
pub use admin_api::*;

/// Start the runtime with this crate's authenticated admin router.
pub async fn start_proxy(
    config: safeyolo_proxy::Config,
) -> Result<safeyolo_proxy::Proxy, safeyolo_proxy::Error> {
    safeyolo_proxy::Proxy::start_with_admin(config, route).await
}
