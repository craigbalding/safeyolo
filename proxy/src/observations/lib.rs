//! Canonical observations, metrics, latency histograms, and bounded packet capture.

pub mod metrics;
pub mod observations;
pub mod packet_capture;
pub mod proxy_latency;

pub type Error = Box<dyn std::error::Error + Send + Sync>;
