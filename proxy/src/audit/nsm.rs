//! Sparse Network Security Monitoring contracts. Lifecycle producers live at
//! the transport owners; this module validates their shared audit representation.

use std::net::SocketAddr;

use serde::Deserialize;
use serde_json::Value;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use super::{Error, ErrorKind, Result};

pub(super) fn is_event(name: &str) -> bool {
    matches!(
        name,
        "network.connection" | "traffic.flow" | "traffic.response_progress" | "security.indicator"
    )
}

/// Decision events participate in NSM joins at scoped request publications.
pub fn is_request_decision(name: &str) -> bool {
    matches!(
        name,
        "security.test_context"
            | "security.pattern_scanner"
            | "security.circuit_breaker"
            | "agent.api_response"
            | "coord.send_received"
            | "coord.publish_progress"
            | "traffic.request_outcome"
            | "security.network_guard"
            | "security.network_guard.evaluated"
            | "security.credential_guard"
            | "security.credential_guard.evaluated"
            | "security.credential_guard.codex_refreshed"
            | "gateway.allow"
            | "gateway.deny"
            | "gateway.refresh_failed"
            | "gateway.https_redirect"
            | "gateway.http_injection_allowed"
    )
}

/// A partial scope must be validated, never treated as an unscoped decision.
pub fn is_scoped(record: &Value) -> bool {
    let name = record["event"].as_str().unwrap_or_default();
    is_event(name)
        || (is_request_decision(name)
            && match name {
                "traffic.request_outcome" => {
                    record["details"].get("gateway_code").is_some()
                        || (record["details"]["status"] == 502
                            && record["details"]["decision"] == "error")
                        || record["details"]["policy_unresolved"] == true
                        || record["details"]["coverage"] == "admin_shield_only"
                        || record["details"]["decision"] == "route_challenge"
                }
                "agent.api_response" => {
                    matches!(
                        record["details"]["status"].as_u64(),
                        Some(401 | 403 | 502 | 503)
                    )
                }
                _ => true,
            }
            && [
                "instance_id",
                "runtime_id",
                "client_connection_id",
                "sandbox_run",
            ]
            .iter()
            .any(|key| record["details"].get(key).is_some()))
}

fn request_decision_valid(record: &Value) -> bool {
    let details = &record["details"];
    let name = record["event"].as_str().unwrap_or_default();
    let bound = ["instance_id", "runtime_id", "client_connection_id"]
        .iter()
        .all(|key| details[key].as_str().is_some_and(|id| required(&[id])))
        && ["request_id", "event_id"]
            .iter()
            .all(|key| record[key].as_str().is_some_and(|id| required(&[id])));
    if name == "coord.send_received" {
        return bound
            && details["connection_id"] == details["client_connection_id"]
            && details["attempt_id"]
                .as_str()
                .is_some_and(crate::diagnostic::valid_attempt_id);
    }
    if name == "coord.publish_progress" {
        return bound
            && details["connection_id"] == details["client_connection_id"]
            && crate::diagnostic::publication(details).is_some();
    }
    if matches!(name, "agent.api_response" | "traffic.request_outcome") {
        return bound
            && details["connection_id"] == details["client_connection_id"]
            && matches!(
                details["status"].as_u64(),
                Some(401 | 403 | 428 | 502 | 503)
            );
    }
    let addon = match name {
        "security.circuit_breaker" => "circuit-breaker",
        "security.pattern_scanner" => "pattern-scanner",
        "security.test_context" => "test-context",
        "security.network_guard" | "security.network_guard.evaluated" => "network-guard",
        "security.credential_guard"
        | "security.credential_guard.evaluated"
        | "security.credential_guard.codex_refreshed" => "credential-guard",
        _ => "service-gateway",
    };
    let evaluated = name.ends_with(".evaluated");
    bound
        && record["host"].as_str().is_some_and(|id| required(&[id]))
        && ((evaluated && record.get("addon").is_none() && record.get("control").is_none())
            || (record["addon"] == addon && record.get("control").is_none())
            || (record["control"] == crate::control_label(addon) && record.get("addon").is_none()))
        && (if evaluated {
            record.get("decision").is_none()
                && matches!(
                    details["outcome"].as_str(),
                    Some("allowed" | "blocked" | "warned" | "bypassed" | "no_detection")
                )
                && if name == "security.network_guard.evaluated" {
                    details["outcome"] != "no_detection"
                        && details
                            .get("pdp")
                            .is_some_and(|pdp| pdp.is_null() || pdp.is_object())
                } else {
                    details["evaluations"].is_array()
                }
        } else {
            matches!(
                record["decision"].as_str(),
                Some("allow" | "deny" | "warn" | "require_approval" | "budget_exceeded" | "log")
            )
        })
        && ((addon == "service-gateway" && details.get("connection_id").is_none())
            || details["connection_id"] == details["client_connection_id"])
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Endpoint {
    Ip { address: SocketAddr },
    Unix { path: Option<String> },
}

/// Transport-wide offsets from attachment of the socket observer.
#[derive(Default, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocketProgress {
    pub read_bytes: u64,
    pub written_bytes: u64,
    pub last_read_ms: Option<u64>,
    pub last_write_ms: Option<u64>,
    pub read_eof_ms: Option<u64>,
    pub write_shutdown_ms: Option<u64>,
    pub elapsed_ms: u64,
}

impl SocketProgress {
    fn valid(&self) -> bool {
        (self.read_bytes > 0) == self.last_read_ms.is_some()
            && (self.written_bytes > 0) == self.last_write_ms.is_some()
            && [
                self.last_read_ms,
                self.last_write_ms,
                self.read_eof_ms,
                self.write_shutdown_ms,
            ]
            .into_iter()
            .flatten()
            .all(|ms| ms <= self.elapsed_ms)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Connection {
    instance_id: String,
    runtime_id: String,
    connection_id: String,
    leg: String,
    transport: String,
    started_at: String,
    ended_at: Option<String>,
    local_endpoint: Option<Endpoint>,
    remote_endpoint: Option<Endpoint>,
    state: String,
    error: Option<String>,
    requested_target: Option<String>,
    resolved_peer: Option<SocketAddr>,
    resolved_origin_peer: Option<SocketAddr>,
    client_connection_id: Option<String>,
    route: Option<String>,
    tls_server_name: Option<String>,
    tls_client_hello: Option<crate::schemas::tls::ClientHello>,
    tls_server_hello: Option<crate::schemas::tls::ServerHelloObservation>,
    tls_sessions: Option<Vec<crate::schemas::tls::TlsSession>>,
    ingress: String,
    socket_progress: Option<SocketProgress>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FlowFailure {
    component: String,
    stage: String,
    category: String,
    hop_status: Option<u16>,
    #[serde(rename = "elapsed_ms")]
    _elapsed_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Flow {
    instance_id: String,
    runtime_id: String,
    client_connection_id: String,
    server_connection_id: Option<String>,
    connect_request_id: Option<String>,
    route: Option<String>,
    upstream_status: Option<u16>,
    prepared_status: Option<u16>,
    first_failure: Option<FlowFailure>,
    #[serde(default, rename = "method")]
    _method: Option<String>,
    #[serde(default, rename = "path")]
    _path: Option<String>,
    #[serde(default, rename = "ms")]
    _ms: Option<f64>,
    #[serde(default, rename = "response_bytes")]
    _response_bytes: Option<u64>,
    #[serde(default)]
    response_progress: Option<ResponseProgress>,
}

fn http_status(status: Option<u16>) -> bool {
    status.is_none_or(|status| (100..=999).contains(&status))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResponseProgress {
    instance_id: String,
    runtime_id: String,
    client_connection_id: String,
    phase: String,
    upstream_status: u16,
    prepared_status: Option<u16>,
    headers_unix_ms: i64,
    first_data_ms: Option<u64>,
    last_data_ms: Option<u64>,
    elapsed_ms: u64,
    last_progress_age_ms: u64,
    upstream_body_bytes: u64,
    downstream_body_bytes: u64,
    upstream_protocol: String,
    downstream_body: String,
    client_receipt: String,
}

impl ResponseProgress {
    fn valid(&self) -> bool {
        required(&[
            &self.instance_id,
            &self.runtime_id,
            &self.client_connection_id,
        ]) && matches!(
            self.phase.as_str(),
            "terminal" | "waiting_for_upstream_data"
        ) && (100..=999).contains(&self.upstream_status)
            && self
                .prepared_status
                .is_none_or(|s| (100..=999).contains(&s))
            && self.headers_unix_ms >= 0
            && self.first_data_ms.is_some() == (self.upstream_body_bytes > 0)
            && self.first_data_ms.is_some() == self.last_data_ms.is_some()
            && self.first_data_ms <= self.last_data_ms
            && self.last_data_ms.unwrap_or(0) <= self.elapsed_ms
            && self.last_progress_age_ms == self.elapsed_ms - self.last_data_ms.unwrap_or(0)
            && (self.downstream_body_bytes == 0 || self.prepared_status.is_some())
            && matches!(
                self.upstream_protocol.as_str(),
                "complete" | "aborted" | "unconfirmed"
            )
            && matches!(
                self.downstream_body.as_str(),
                "complete" | "body_error" | "released_before_eof" | "unobserved" | "in_progress"
            )
            && self.client_receipt == "unknown"
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Indicator {
    instance_id: String,
    runtime_id: String,
    indicator_type: String,
    sensor: String,
    rule: String,
    confidence: f64,
    connection_id: Option<String>,
    direction: Option<String>,
    evidence_hash: Option<String>,
    content_type: Option<String>,
    inspected_bytes: Option<u64>,
    prefix_truncated: Option<bool>,
    source: Option<crate::schemas::indicator::SourceEvidence>,
    novelty: Option<crate::schemas::novelty::Evidence>,
}

fn invalid() -> Error {
    Error(ErrorKind::Encoding)
}

fn required(values: &[&str]) -> bool {
    values.iter().all(|value| !value.trim().is_empty())
}

fn optional(value: Option<&str>) -> bool {
    value.is_none_or(|value| required(&[value]))
}

fn decode<T: serde::de::DeserializeOwned>(value: Value) -> Result<T> {
    serde_json::from_value(value).map_err(|_| invalid())
}

impl Connection {
    fn valid(&self) -> bool {
        if self.socket_progress.as_ref().is_some_and(|p| !p.valid()) {
            return false;
        }
        let Ok(start) = OffsetDateTime::parse(&self.started_at, &Rfc3339) else {
            return false;
        };
        let end = match self.ended_at.as_deref() {
            Some(value) => match OffsetDateTime::parse(value, &Rfc3339) {
                Ok(value) if value >= start => Some(value),
                _ => return false,
            },
            None => None,
        };
        required(&[
            &self.instance_id,
            &self.runtime_id,
            &self.connection_id,
            &self.ingress,
        ]) && matches!(self.leg.as_str(), "client_to_proxy" | "proxy_to_upstream")
            && matches!(
                (self.state.as_str(), end),
                ("open" | "updated", None) | ("closed" | "failed", Some(_))
            )
            && optional(self.error.as_deref())
            && optional(self.requested_target.as_deref())
            && optional(self.client_connection_id.as_deref())
            && optional(self.tls_server_name.as_deref())
            && self
                .tls_client_hello
                .as_ref()
                .is_none_or(|hello| self.leg == "client_to_proxy" && hello.valid())
            && self.tls_sessions.as_ref().is_none_or(|sessions| {
                self.leg == "proxy_to_upstream"
                    && sessions.len() <= 2
                    && sessions.iter().all(crate::schemas::tls::TlsSession::valid)
            })
            && self
                .tls_server_hello
                .as_ref()
                .is_none_or(|hello| self.leg == "proxy_to_upstream" && hello.valid())
            && self
                .route
                .as_deref()
                .is_none_or(|route| matches!(route, "direct" | "parent" | "provider"))
            && [&self.local_endpoint, &self.remote_endpoint]
                .into_iter()
                .all(|endpoint| match (self.transport.as_str(), endpoint) {
                    ("tcp", Some(Endpoint::Ip { .. })) | ("tcp" | "unix" | "stream", None) => true,
                    ("unix", Some(Endpoint::Unix { path })) => optional(path.as_deref()),
                    _ => false,
                })
            && self.resolved_peer.is_none_or(|peer| {
                self.transport == "tcp"
                    && match &self.remote_endpoint {
                        Some(Endpoint::Ip { address }) => peer == *address,
                        None => true,
                        _ => false,
                    }
            })
            && self.resolved_origin_peer.is_none_or(|peer| {
                self.transport == "tcp"
                    && self.route.as_deref() != Some("parent")
                    && self.resolved_peer == Some(peer)
            })
    }
}

pub(super) fn validate(record: &Value) -> Result<()> {
    let name = record["event"].as_str().ok_or_else(invalid)?;
    let expected_kind = match name {
        "network.connection" => "network",
        "traffic.flow" | "traffic.response_progress" => "traffic",
        "security.indicator" => "security",
        "agent.api_response" => "agent",
        "coord.send_received" | "coord.publish_progress" => "coord",
        "traffic.request_outcome" => "traffic",
        name if is_request_decision(name) => {
            if name.starts_with("gateway.") {
                "gateway"
            } else {
                "security"
            }
        }
        _ => return Err(invalid()),
    };
    if record["kind"] != expected_kind {
        return Err(invalid());
    }
    let mut details = record["details"].as_object().ok_or_else(invalid)?.clone();
    // Attribution has one authority and one wire location.
    if let Some(attribution) = details.remove("attribution")
        && !attribution.is_object()
    {
        return Err(invalid());
    }
    if let Some(run) = details.remove("sandbox_run").filter(|run| !run.is_null()) {
        let run: safeyolo_agent_run::AgentRun = decode(run)?;
        if !required(&[&run.agent, &run.agent_id])
            || record["agent"] != run.agent
            || run.run_id.len() != 32
            || !run.run_id.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(invalid());
        }
    }
    let details = Value::Object(details);
    let valid = match name {
        "traffic.response_progress" => {
            decode::<ResponseProgress>(details)?.valid()
                && record["request_id"]
                    .as_str()
                    .is_some_and(|id| required(&[id]))
        }
        "network.connection" => decode::<Connection>(details)?.valid(),
        "traffic.flow" => {
            let flow: Flow = decode(details)?;
            required(&[
                &flow.instance_id,
                &flow.runtime_id,
                &flow.client_connection_id,
            ]) && optional(flow.server_connection_id.as_deref())
                && optional(flow.connect_request_id.as_deref())
                && matches!(
                    flow.route.as_deref(),
                    None | Some("direct" | "parent" | "provider")
                )
                && http_status(flow.upstream_status)
                && http_status(flow.prepared_status)
                && flow.response_progress.as_ref().is_none_or(|progress| {
                    progress.valid()
                        && progress.phase == "terminal"
                        && progress.instance_id == flow.instance_id
                        && progress.runtime_id == flow.runtime_id
                        && progress.client_connection_id == flow.client_connection_id
                        && Some(progress.upstream_status) == flow.upstream_status
                        && progress.prepared_status == flow.prepared_status
                })
                && flow.first_failure.is_none_or(|failure| {
                    failure.component == "proxy"
                        && http_status(failure.hop_status)
                        && matches!(
                            failure.stage.as_str(),
                            "client_tls"
                                | "local_policy"
                                | "dns"
                                | "direct_tcp"
                                | "parent_tcp"
                                | "parent_tls"
                                | "parent_connect"
                                | "parent_connection"
                                | "origin_tls"
                                | "http_send_or_headers"
                                | "http_handshake"
                                | "provider_connect"
                                | "gateway_approval"
                                | "audit_request_start"
                        )
                        && matches!(
                            failure.category.as_str(),
                            "unknown_issuer"
                                | "unknown_ca_alert"
                                | "proxy_ca_unavailable"
                                | "proxy_ca_invalid_time"
                                | "certificate_setup_failed"
                                | "certificate_name_mismatch"
                                | "invalid_certificate"
                                | "connection_refused"
                                | "host_unreachable"
                                | "network_unreachable"
                                | "connection_reset"
                                | "timed_out"
                                | "transport_error"
                                | "http_error"
                                | "http_refusal"
                                | "denied"
                                | "identity_unavailable"
                                | "audit_unavailable"
                        )
                })
                && record["request_id"]
                    .as_str()
                    .is_some_and(|id| required(&[id]))
        }
        "security.indicator" => {
            let indicator: Indicator = decode(details)?;
            required(&[
                &indicator.instance_id,
                &indicator.runtime_id,
                &indicator.indicator_type,
                &indicator.sensor,
                &indicator.rule,
            ]) && indicator.confidence.is_finite()
                && (0.0..=1.0).contains(&indicator.confidence)
                && optional(indicator.connection_id.as_deref())
                && indicator
                    .novelty
                    .as_ref()
                    .is_none_or(|novelty| novelty.valid(indicator.connection_id.as_deref()))
                && indicator.source.as_ref().is_none_or(|source| {
                    required(&[&source.request_id, &source.connection_id, &source.host])
                        && source.matched_fingerprints > 0
                        && source.matched_fingerprints <= source.source_fingerprints
                        && evidence_hash(&source.evidence_hash)
                })
                && indicator
                    .content_type
                    .as_deref()
                    .is_none_or(|value| !value.trim().is_empty() && value.len() <= 128)
                && (indicator.inspected_bytes.is_none() && indicator.prefix_truncated.is_none()
                    || indicator.evidence_hash.is_some())
                && optional(record.get("request_id").and_then(Value::as_str))
                && indicator.direction.as_deref().is_none_or(|direction| {
                    matches!(direction, "client_to_server" | "server_to_client")
                })
                && indicator.evidence_hash.as_deref().is_none_or(evidence_hash)
                && record.get("decision").is_none()
                && record.get("approval").is_none()
        }
        name if is_request_decision(name) => request_decision_valid(record),
        _ => false,
    };
    if valid { Ok(()) } else { Err(invalid()) }
}

fn evidence_hash(hash: &str) -> bool {
    hash.strip_prefix("sha256:").is_some_and(|digest| {
        digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

#[cfg(test)]
#[path = "../../component-tests/audit/nsm.rs"]
mod tests;
