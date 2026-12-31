pub(crate) use crate::Error;
pub use crate::coord_rooms::federation::*;
pub use crate::coord_rooms::{bootstrap, open};
pub use serde_json::{Value, json};
pub use std::{fs, path::Path};

#[path = "../coord_rooms/federation/tests.rs"]
mod tests;
