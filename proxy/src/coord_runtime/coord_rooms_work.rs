pub use safeyolo_proxy::coord_rooms::work::*;

#[cfg(all(test, feature = "coord-runtime-tests"))]
pub(crate) use crate::coord_rooms::{hash, now};
#[cfg(all(test, feature = "coord-runtime-tests"))]
pub(crate) use rusqlite::{Connection, params};
#[cfg(all(test, feature = "coord-runtime-tests"))]
pub(crate) use serde_json::{Value, json};

#[cfg(all(test, feature = "coord-runtime-tests"))]
#[path = "../coord_rooms/work/tests.rs"]
mod tests;
