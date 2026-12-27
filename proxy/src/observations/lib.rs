//! Canonical observations and bounded packet capture, independent of the proxy runtime.

pub mod observations;
pub mod packet_capture;

pub type Error = Box<dyn std::error::Error + Send + Sync>;
