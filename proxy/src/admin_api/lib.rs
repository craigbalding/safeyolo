//! Authenticated admin HTTP routes above the proxy runtime.
#[path = "api.rs"]
pub mod admin_api;
pub use admin_api::*;
