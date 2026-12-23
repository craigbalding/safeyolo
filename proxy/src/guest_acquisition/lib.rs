//! Verified guest archive metadata, decoding and private staging.
pub type Error = Box<dyn std::error::Error + Send + Sync>;
mod archive;
pub mod guest_oci;
mod mapping;
mod package;
#[cfg(feature = "oci")]
pub mod registry;
pub use archive::{
    Commands, DirectCommands, DownloadDecoder, StageCleanupError, prepare, validate_assets,
};
pub use mapping::{ARCHIVE_BASE, ID_COUNT, Mapping};
pub use package::{PackageGuest, PackageUse, consumer_platform};
#[cfg(test)]
#[path = "../../component-tests/guest_archive/archive.rs"]
mod tests;
