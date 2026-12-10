//! Runtime mapping for the shared GitHub reference parser.
pub(crate) use safeyolo_coord_client::github_reference::Reference;
impl From<safeyolo_coord_client::github_reference::ReferenceError> for super::WorkError {
    fn from(error: safeyolo_coord_client::github_reference::ReferenceError) -> Self {
        Self(error.0, error.1)
    }
}
