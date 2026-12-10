//! Complete-message content inspection and lossless HTTP decoding.
//! Transport, policy, identity and evidence publication belong to the caller.
#[cfg(feature = "content-inspection")]
mod inspection;
#[cfg(feature = "content-inspection")]
pub use inspection::*;
#[cfg(feature = "content-inspection")]
mod codec_tables;
#[cfg(feature = "content-inspection")]
pub mod credential_detection;
#[cfg(feature = "content-inspection")]
pub mod credential_text;
pub mod host_names;
#[cfg(feature = "content-inspection")]
pub mod http_content;
#[cfg(feature = "content-inspection")]
pub mod resources;
#[cfg(feature = "content-inspection")]
pub mod secret;
#[cfg(feature = "content-inspection")]
pub mod text;

#[cfg(all(test, feature = "content-inspection"))]
#[path = "../../../component-tests/inspection/unit/http_content_buffer_tests.rs"]
mod http_content_buffer_tests;
#[cfg(all(test, feature = "content-inspection"))]
#[path = "../../../component-tests/inspection/unit/http_content_tests.rs"]
mod http_content_tests;
#[cfg(all(test, feature = "content-inspection"))]
#[path = "../../../component-tests/inspection/unit/inspection_tests.rs"]
mod inspection_tests;

#[cfg(test)]
#[path = "../../../component-tests/inspection/host_names.rs"]
mod host_names_tests;

#[cfg(all(test, feature = "content-inspection"))]
#[path = "../../../component-tests/inspection/credential_detection.rs"]
mod credential_detection_tests;
