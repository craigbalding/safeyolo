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
pub struct ResponseProgress<S = String> {
    instance_id: S,
    runtime_id: S,
    client_connection_id: S,
    phase: S,
    upstream_status: u16,
    prepared_status: Option<u16>,
    headers_unix_ms: i64,
    first_data_ms: Option<u64>,
    last_data_ms: Option<u64>,
    elapsed_ms: u64,
    last_progress_age_ms: u64,
    upstream_body_bytes: u64,
    downstream_body_bytes: u64,
    upstream_protocol: S,
    downstream_body: S,
    client_receipt: S,
}

impl<S: AsRef<str>> ResponseProgress<S> {
    fn valid(&self) -> bool {
        required(&[
            self.instance_id.as_ref(),
            self.runtime_id.as_ref(),
            self.client_connection_id.as_ref(),
        ]) && matches!(
            self.phase.as_ref(),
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
                self.upstream_protocol.as_ref(),
                "complete" | "aborted" | "unconfirmed"
            )
            && matches!(
                self.downstream_body.as_ref(),
                "complete" | "body_error" | "released_before_eof" | "unobserved" | "in_progress"
            )
            && self.client_receipt.as_ref() == "unknown"
    }

    /// Validate the terminal snapshot against its containing flow. The audit
    /// writer and borrowed event follower use the same schema and invariants.
    pub fn valid_for_flow(
        &self,
        instance: &str,
        runtime: &str,
        client: &str,
        upstream_status: Option<u16>,
        prepared_status: Option<u16>,
    ) -> bool {
        self.valid()
            && self.phase.as_ref() == "terminal"
            && self.instance_id.as_ref() == instance
            && self.runtime_id.as_ref() == runtime
            && self.client_connection_id.as_ref() == client
            && Some(self.upstream_status) == upstream_status
            && self.prepared_status == prepared_status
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

fn decode_details<T: serde::de::DeserializeOwned>(
    details: &serde_json::Map<String, Value>,
) -> Result<T> {
    // Shared fields are validated separately. Borrow the remaining entries so
    // connection and TLS validation does not copy the whole JSON tree.
    let fields = details
        .iter()
        .filter(|(key, _)| !matches!(key.as_str(), "attribution" | "sandbox_run"))
        .map(|(key, value)| (key.as_str(), value));
    T::deserialize(serde::de::value::MapDeserializer::<_, serde_json::Error>::new(fields))
        .map_err(|_| invalid())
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
    let details = record["details"].as_object().ok_or_else(invalid)?;
    // Attribution has one authority and one wire location.
    if let Some(attribution) = details.get("attribution")
        && !attribution.is_object()
    {
        return Err(invalid());
    }
    if let Some(run) = details.get("sandbox_run").filter(|run| !run.is_null()) {
        let run = safeyolo_agent_run::AgentRun::deserialize(run).map_err(|_| invalid())?;
        if !required(&[&run.agent, &run.agent_id])
            || record["agent"] != run.agent
            || run.run_id.len() != 32
            || !run.run_id.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(invalid());
        }
    }
    let valid = match name {
        "traffic.response_progress" => {
            decode_details::<ResponseProgress>(details)?.valid()
                && record["request_id"]
                    .as_str()
                    .is_some_and(|id| required(&[id]))
        }
        "network.connection" => decode_details::<Connection>(details)?.valid(),
        "traffic.flow" => {
            let flow: Flow = decode_details(details)?;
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
                    progress.valid_for_flow(
                        &flow.instance_id,
                        &flow.runtime_id,
                        &flow.client_connection_id,
                        flow.upstream_status,
                        flow.prepared_status,
                    )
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
            let indicator: Indicator = decode_details(details)?;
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

/// Fast-path validation for `traffic.flow` directly over `Event` + `CircuitValue`
/// without cloning or round-tripping through `serde_json::Value`.
/// Returns `Some(Ok(()))` when definitively valid, `Some(Err(_))` when definitively
/// invalid, or `None` to defer rare cases (e.g. `first_failure` or raw `sandbox_run`)
/// to full `validate(&Value)`.
pub(super) fn validate_traffic_flow_fast(event: &super::Event) -> Option<Result<()>> {
    use safeyolo_python_json::circuit_value::CircuitValue;

    if event.event != "traffic.flow" {
        return None;
    }
    if event.kind != super::Kind::Traffic {
        return Some(Err(invalid()));
    }
    if !event
        .request_id
        .as_deref()
        .is_some_and(|id| required(&[id]))
    {
        return Some(Err(invalid()));
    }
    if let Some(scope) = &event.request_scope
        && let Some(run) = &scope.sandbox_run
    {
        if !required(&[&run.agent, &run.agent_id])
            || event.agent.as_deref() != Some(run.agent.as_str())
            || run.run_id.len() != 32
            || !run.run_id.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Some(Err(invalid()));
        }
    }

    enum Field<'a> {
        Val(&'a Value),
        Cv(&'a CircuitValue),
    }
    impl<'a> Field<'a> {
        fn as_json(&self) -> Option<&'a Value> {
            match self {
                Self::Val(v) => Some(v),
                Self::Cv(CircuitValue::Other(v)) => Some(v),
                _ => None,
            }
        }
        fn is_null(&self) -> bool {
            match self {
                Self::Val(v) => v.is_null(),
                Self::Cv(CircuitValue::Other(v)) => v.is_null(),
                Self::Cv(CircuitValue::Float(f)) => !f.is_finite(),
                _ => false,
            }
        }
        fn as_str(&self) -> Option<&'a str> {
            match self {
                Self::Val(v) => v.as_str(),
                Self::Cv(CircuitValue::Other(v)) => v.as_str(),
                _ => None,
            }
        }
        fn as_u64(&self) -> Option<u64> {
            match self {
                Self::Val(v) => v.as_u64(),
                Self::Cv(CircuitValue::Integer(n)) => u64::try_from(n).ok(),
                Self::Cv(CircuitValue::Other(v)) => v.as_u64(),
                _ => None,
            }
        }
        fn is_f64(&self) -> bool {
            match self {
                Self::Val(v) => v.as_f64().is_some(),
                Self::Cv(CircuitValue::Float(f)) => f.is_finite(),
                Self::Cv(CircuitValue::Integer(n)) => {
                    i64::try_from(n).is_ok() || u64::try_from(n).is_ok()
                }
                Self::Cv(CircuitValue::Other(v)) => v.as_f64().is_some(),
                _ => false,
            }
        }
        fn is_object(&self) -> bool {
            match self {
                Self::Val(v) => v.is_object(),
                Self::Cv(CircuitValue::Object(_)) => true,
                Self::Cv(CircuitValue::Other(v)) => v.is_object(),
                _ => false,
            }
        }
        fn validate_sandbox_run(&self, event_agent: Option<&str>) -> bool {
            fn check_run_fields(
                agent: Option<&str>,
                agent_id: Option<&str>,
                run_id: Option<&str>,
                event_agent: Option<&str>,
            ) -> bool {
                let (Some(agent), Some(agent_id), Some(run_id)) = (agent, agent_id, run_id) else {
                    return false;
                };
                required(&[agent, agent_id])
                    && event_agent == Some(agent)
                    && run_id.len() == 32
                    && run_id.bytes().all(|b| b.is_ascii_hexdigit())
            }
            match self {
                Self::Val(Value::Object(map))
                | Self::Cv(CircuitValue::Other(Value::Object(map))) => {
                    if map.len() != 3 {
                        return false;
                    }
                    check_run_fields(
                        map.get("agent").and_then(Value::as_str),
                        map.get("agent_id").and_then(Value::as_str),
                        map.get("run_id").and_then(Value::as_str),
                        event_agent,
                    )
                }
                Self::Cv(CircuitValue::Object(map)) => {
                    if map.len() != 3 {
                        return false;
                    }
                    let get_str = |k: &str| match map.get(k) {
                        Some(CircuitValue::Other(v)) => v.as_str(),
                        _ => None,
                    };
                    check_run_fields(
                        get_str("agent"),
                        get_str("agent_id"),
                        get_str("run_id"),
                        event_agent,
                    )
                }
                _ => false,
            }
        }
    }

    let field = |key: &str| match &event.details {
        CircuitValue::Other(Value::Object(map)) => map.get(key).map(Field::Val),
        CircuitValue::Object(map) => map.get(key).map(Field::Cv),
        _ => None,
    };

    let has_trusted_attr = event.attribution.as_ref().is_some_and(|attr| {
        attr.evidence_owner.is_some()
            || attr.trusted_transport_identity.is_some()
            || attr.initiator.is_some()
            || attr.status.is_some()
            || attr.provenance.is_some()
    });
    let mut has_instance = event
        .request_scope
        .as_ref()
        .is_some_and(|s| required(&[&s.instance_id]));
    let mut has_runtime = event
        .request_scope
        .as_ref()
        .is_some_and(|s| required(&[&s.runtime_id]));
    let mut has_client_conn = event
        .request_scope
        .as_ref()
        .is_some_and(|s| required(&[&s.client_connection_id]));

    let mut check_entry = |key: &str, field: Field<'_>| -> Option<Result<()>> {
        match key {
            "instance_id" => {
                if event.request_scope.is_none() {
                    let s = match field.as_str() {
                        Some(s) if required(&[s]) => s,
                        _ => return Some(Err(invalid())),
                    };
                    let _ = s;
                    has_instance = true;
                }
            }
            "runtime_id" => {
                if event.request_scope.is_none() {
                    let s = match field.as_str() {
                        Some(s) if required(&[s]) => s,
                        _ => return Some(Err(invalid())),
                    };
                    let _ = s;
                    has_runtime = true;
                }
            }
            "client_connection_id" => {
                if event.request_scope.is_none() {
                    let s = match field.as_str() {
                        Some(s) if required(&[s]) => s,
                        _ => return Some(Err(invalid())),
                    };
                    let _ = s;
                    has_client_conn = true;
                }
            }
            "server_connection_id" | "connect_request_id" => {
                if !field.is_null() {
                    if !field.as_str().is_some_and(|s| required(&[s])) {
                        return Some(Err(invalid()));
                    }
                }
            }
            "route" => {
                if !field.is_null() {
                    if !matches!(field.as_str(), Some("direct" | "parent" | "provider")) {
                        return Some(Err(invalid()));
                    }
                }
            }
            "upstream_status" | "prepared_status" => {
                if !field.is_null() {
                    if !field.as_u64().is_some_and(|s| (100..=999).contains(&s)) {
                        return Some(Err(invalid()));
                    }
                }
            }
            "first_failure" => {
                if !field.is_null() {
                    return None; // Defer failure payload validation to full nsm::validate
                }
            }
            "method" | "path" => {
                if !field.is_null() && field.as_str().is_none() {
                    return Some(Err(invalid()));
                }
            }
            "ms" => {
                if !field.is_null() && !field.is_f64() {
                    return Some(Err(invalid()));
                }
            }
            "response_bytes" => {
                if !field.is_null() && field.as_u64().is_none() {
                    return Some(Err(invalid()));
                }
            }
            "response_progress" => {} // Validate with the complete flow scope below.
            "attribution" => {
                if !has_trusted_attr && !field.is_object() {
                    return Some(Err(invalid()));
                }
            }
            "sandbox_run" => {
                if event.request_scope.is_none()
                    && !field.is_null()
                    && !field.validate_sandbox_run(event.agent.as_deref())
                {
                    return Some(Err(invalid()));
                }
            }
            _ => return Some(Err(invalid())),
        }
        Some(Ok(()))
    };

    match &event.details {
        CircuitValue::Other(Value::Object(map)) => {
            for (key, value) in map {
                match check_entry(key, Field::Val(value)) {
                    Some(Ok(())) => {}
                    other => return other,
                }
            }
        }
        CircuitValue::Object(map) => {
            for (key, value) in map {
                match check_entry(key, Field::Cv(value)) {
                    Some(Ok(())) => {}
                    other => return other,
                }
            }
        }
        _ => return Some(Err(invalid())),
    }

    if let Some(progress) = field("response_progress").filter(|value| !value.is_null()) {
        // A typed Python value can require its existing conversion semantics.
        // Native flow producers already retain their nested plain JSON.
        let progress = progress.as_json()?;
        let Ok(progress) = ResponseProgress::<&str>::deserialize(progress) else {
            return Some(Err(invalid()));
        };
        let scope = event.request_scope.as_ref();
        let instance = scope
            .map(|s| s.instance_id.as_str())
            .or_else(|| field("instance_id").and_then(|v| v.as_str()));
        let runtime = scope
            .map(|s| s.runtime_id.as_str())
            .or_else(|| field("runtime_id").and_then(|v| v.as_str()));
        let client = scope
            .map(|s| s.client_connection_id.as_str())
            .or_else(|| field("client_connection_id").and_then(|v| v.as_str()));
        let status = |key| {
            field(key)
                .and_then(|v| v.as_u64())
                .and_then(|s| u16::try_from(s).ok())
        };
        if !progress.valid_for_flow(
            instance.unwrap_or_default(),
            runtime.unwrap_or_default(),
            client.unwrap_or_default(),
            status("upstream_status"),
            status("prepared_status"),
        ) {
            return Some(Err(invalid()));
        }
    }

    if has_instance && has_runtime && has_client_conn {
        Some(Ok(()))
    } else {
        Some(Err(invalid()))
    }
}

#[cfg(test)]
#[path = "../../component-tests/audit/nsm.rs"]
mod tests;
