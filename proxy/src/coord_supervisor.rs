//! Proxy-owned launch integration for the shared Coord supervisor.
pub use safeyolo_coord_client::coord_supervisor::*;
#[path = "coord_supervisor_host.rs"]
pub mod host;
