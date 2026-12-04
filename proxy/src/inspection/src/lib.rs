//! Complete-message content inspection and lossless HTTP decoding.
//! Transport, policy, identity and evidence publication belong to the caller.
mod inspection;
pub use inspection::*;
mod codec_tables;
pub mod credential_detection;
pub mod credential_text;
pub mod host_names;
pub mod http_content;
pub mod resources;
pub mod secret;
pub mod text;

#[cfg(test)]
#[path = "../../../component-tests/inspection/unit/http_content_buffer_tests.rs"]
mod http_content_buffer_tests;
#[cfg(test)]
#[path = "../../../component-tests/inspection/unit/http_content_tests.rs"]
mod http_content_tests;
#[cfg(test)]
#[path = "../../../component-tests/inspection/unit/inspection_tests.rs"]
mod inspection_tests;

#[cfg(test)]
#[path = "../../../component-tests/inspection/host_names.rs"]
mod host_names_tests;

#[cfg(test)]
#[path = "../../../component-tests/inspection/credential_detection.rs"]
mod credential_detection_tests;
