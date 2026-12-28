//! Shared indicator submission through the transport-owned NSM namespace.

use serde_json::json;

use crate::{ConnectionIdentity, audit, connection_events::ConnectionEvents};

#[derive(Clone, Copy)]
pub enum Direction {
    Request,
    Response,
}

impl Direction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Request => "client_to_server",
            Self::Response => "server_to_client",
        }
    }
}

pub struct ContentMetadata {
    pub content_type: &'static str,
    pub inspected_bytes: usize,
    pub prefix_truncated: bool,
}

pub use safeyolo_audit_log::schemas::indicator::SourceEvidence;

/// Sensors supply observations, never an enforcement decision or attribution.
pub struct Indicator<'a> {
    pub indicator_type: &'static str,
    pub sensor: &'static str,
    pub rule: &'static str,
    pub confidence: f64,
    pub severity: audit::Severity,
    pub summary: &'static str,
    pub connection_id: Option<&'a str>,
    pub direction: Option<Direction>,
    pub evidence_hash: Option<&'a str>,
    pub content: Option<&'a ContentMetadata>,
    pub source: Option<&'a SourceEvidence>,
    pub novelty: Option<&'a crate::connection_events::novelty::Evidence>,
}

pub fn emit(
    events: &ConnectionEvents,
    identity: &ConnectionIdentity,
    request_id: Option<&str>,
    host: Option<&str>,
    indicator: Indicator<'_>,
) {
    let mut event = audit::Event::new(
        "security.indicator",
        audit::Kind::Security,
        indicator.severity,
        indicator.summary,
    );
    event.request_id = request_id.map(str::to_owned);
    event.host = host.map(str::to_owned);
    let mut details = json!({
        "indicator_type":indicator.indicator_type, "sensor":indicator.sensor,
        "rule":indicator.rule, "confidence":indicator.confidence,
    });
    if let Some(connection) = indicator.connection_id {
        details["connection_id"] = json!(connection);
    }
    if let Some(direction) = indicator.direction {
        details["direction"] = json!(direction.as_str());
    }
    if let Some(hash) = indicator.evidence_hash {
        details["evidence_hash"] = json!(hash);
    }
    if let Some(content) = indicator.content {
        details["content_type"] = json!(content.content_type);
        details["inspected_bytes"] = json!(content.inspected_bytes);
        details["prefix_truncated"] = json!(content.prefix_truncated);
    }
    if let Some(source) = indicator.source {
        details["source"] = json!(source);
    }
    if let Some(novelty) = indicator.novelty {
        details["novelty"] = json!(novelty);
    }
    events.emit(identity, event, details);
}
