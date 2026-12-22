//! One projection for already validated request records. No links, matching by
//! time, payloads, free-form errors or inferred client completion.
use serde_json::{Value, json};

mod access;
mod groups;
mod http429;
mod progress;
mod server;
pub use groups::Observations;
pub use progress::pending;

macro_rules! findings {
    ($($kind:ident => ($id:literal, $next:literal)),+ $(,)?) => {
        #[derive(Clone, Copy)]
        enum Finding { $($kind),+ }
        impl Finding {
            fn id(self) -> &'static str { match self { $(Self::$kind => $id),+ } }
            fn next(self) -> &'static str { match self { $(Self::$kind => $next),+ } }
        }
    };
}

findings! {
    MissingContext => ("missing_context", "Check the required test context."),
    MalformedContext => ("malformed_context", "Correct the test context format."),
    AuthMissing => ("auth_missing", "Check that the client sends Bearer authorization to the Agent API."),
    AuthRejected => ("auth_rejected", "Check the Agent API authorization for this instance."),
    AdminDenied => ("admin_denied", "Check the destination and port."),
    GatewayDenied => ("gateway_denied", "Inspect the local service gateway decision."),
    CircuitBlocked => ("circuit_blocked", "Check the current circuit state and the preceding failures for this destination."),
    GatewayUnavailable => ("gateway_unavailable", "Inspect the local gateway condition before considering another attempt."),
    SendReceived => ("coord_send_received", "The authenticated request reached the local handler. Check publication progress for this request before drawing conclusions about delivery."),
    Publication => ("coord_publication", "Compare the message ID and sequence with retained room history. An acknowledgement cannot confirm peer visibility."),
    AgentUnavailable => ("agent_unavailable", "Check the local Agent API operation and its dependencies."),
    ProxyError => ("proxy_error", "Check the first failure and whether the proxy received upstream headers."),
    PolicyUnresolved => ("policy_unresolved", "Check which named policy check could not complete."),
    Denied => ("denied", "Inspect the named local control and its decision."),
    Approval => ("approval", "Check current approval state before retrying."),
    Budget => ("budget", "Check the named control's budget and retry delay."),
    Failure => ("failure", "Inspect the first recorded failure stage and category."),
    Upstream => ("upstream", "Compare upstream and prepared status for this attempt."),
    Prepared => ("prepared", "Find the scoped decision. Prepared status alone cannot identify the cause."),
    Progress => ("progress", "Compare body and protocol state with client completion evidence."),
    Unknown => ("unknown", "Check pending traffic and available client evidence."),
}

fn identifier(value: &Value) -> Option<&str> {
    value.as_str().filter(|s| {
        (1..=128).contains(&s.len())
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    })
}

/// Shared allowlist for both the local response marker and retained audit input.
pub fn gateway_unavailable(code: &str) -> Option<&'static str> {
    [
        "GATEWAY_CONFIGURATION_ERROR",
        "GATEWAY_COMPATIBILITY_ERROR",
        "GATEWAY_IDENTITY_UNAVAILABLE",
        "GATEWAY_BODY_UNAVAILABLE",
        "GATEWAY_DOCKER_RECONCILIATION_REQUIRED",
        "GATEWAY_DOCKER_OUTCOME_UNKNOWN",
    ]
    .into_iter()
    .find(|&known| known == code)
}

/// Only pass records that have passed parse_record. Never project an unscoped
/// decision as evidence about another instance or an adjacent request.
pub fn project(row: &Value) -> Option<Value> {
    use Finding::*;
    let d = &row["details"];
    let event = row["event"].as_str()?;
    let instance = identifier(&d["instance_id"])?;
    let runtime = identifier(&d["runtime_id"])?;
    let request = identifier(&row["request_id"])?;
    let (finding, mut fields) = match event {
        "coord.send_received" => {
            let id = d["attempt_id"].as_str().filter(|id| valid_attempt_id(id))?;
            (SendReceived, json!({"attempt_id":id}))
        }
        "coord.publish_progress" => (Publication, publication(d)?),
        "traffic.flow" => {
            let failure = &d["first_failure"];
            let mut item = json!({"prepared_status":d["prepared_status"]});
            if let Some(status) = d.get("upstream_status") {
                item["upstream_status"] = status.clone();
            }
            let progress = &d["response_progress"];
            if progress["phase"] == "terminal" {
                for field in [
                    "phase",
                    "upstream_protocol",
                    "downstream_body",
                    "upstream_body_bytes",
                    "downstream_body_bytes",
                    "headers_unix_ms",
                    "elapsed_ms",
                    "last_progress_age_ms",
                ] {
                    item[field] = progress[field].clone();
                }
            }
            let finding = if failure.is_object() {
                if let Some(route @ ("direct" | "parent" | "provider")) = d["route"].as_str() {
                    item["route"] = json!(route);
                }
                if let Some(status) = failure["hop_status"].as_u64() {
                    item["hop_status"] = json!(status);
                }
                item["stage"] = failure["stage"].clone();
                item["category"] = failure["category"].clone();
                Failure
            } else if d["upstream_status"].is_number() {
                Upstream
            } else if d["prepared_status"].is_number() {
                Prepared
            } else {
                Unknown
            };
            (finding, item)
        }
        "traffic.response_progress" => (
            Progress,
            json!({
                "phase":d["phase"], "upstream_protocol":d["upstream_protocol"],
                "prepared_status":d["prepared_status"], "upstream_status":d["upstream_status"],
                "upstream_body_bytes":d["upstream_body_bytes"], "downstream_body_bytes":d["downstream_body_bytes"],
                "headers_unix_ms":d["headers_unix_ms"], "elapsed_ms":d["elapsed_ms"],
                "client_receipt":"unknown", "application_completion":"unknown",
                "downstream_body":d["downstream_body"],"last_progress_age_ms":d["last_progress_age_ms"]
            }),
        ),
        "security.circuit_breaker" if row["decision"] == "deny" => {
            let state = d["circuit_state"]
                .as_str()
                .filter(|v| matches!(*v, "open" | "half_open"));
            let mut item = json!({"decision":"deny","state":state});
            if let Some(seconds) = d["retry_after"].as_u64() {
                item["retry_after_seconds"] = json!(seconds);
            }
            (CircuitBlocked, item)
        }
        "agent.api_response" if matches!(d["status"].as_u64(), Some(502 | 503)) => {
            let mut item = json!({"status":d["status"]});
            if d["audit_event"] == "coord.publish_outcome_unknown" {
                item["condition"] = json!("coord_publish_unknown");
            } else if d["failure"] == "coord_unavailable" {
                item["condition"] = json!("coord_unavailable");
            }
            (AgentUnavailable, item)
        }
        "agent.api_response" => {
            let finding = match (d["status"].as_u64(), d.get("audit_event")) {
                (Some(401), Some(Value::Null)) => AuthMissing,
                (Some(401), Some(intent)) if intent == "security.agent_auth_failed" => AuthRejected,
                (Some(403), _) => Denied,
                _ => return None,
            };
            (finding, json!({}))
        }
        "traffic.request_outcome"
            if d["coverage"] == "admin_shield_only"
                && d["blocked_by"] == "admin-shield"
                && d["block_reason"] == "admin_port_access"
                && row["decision"] == "deny" =>
        {
            (AdminDenied, json!({"decision":"deny"}))
        }
        "traffic.request_outcome" if d["decision"] == "error" && d["status"] == 502 => {
            (ProxyError, json!({"decision":"error"}))
        }
        "traffic.request_outcome" if d["decision"] == "route_challenge" => (
            GatewayDenied,
            json!({"decision":"deny","code":"GATEWAY_ROUTE_CHALLENGE"}),
        ),
        "traffic.request_outcome"
            if d["policy_unresolved"] == true && row["decision"] == "deny" =>
        {
            (PolicyUnresolved, json!({"decision":"deny"}))
        }
        "traffic.request_outcome" => match d["gateway_code"].as_str()? {
            code @ ("GATEWAY_RISKY_ROUTE"
            | "INVALID_TOKEN"
            | "GATEWAY_AUTH_REQUIRED"
            | "GATEWAY_INJECTION_ERROR"
            | "GATEWAY_REFRESH_UNAVAILABLE"
            | "GATEWAY_DENIED") => (GatewayDenied, json!({"decision":"deny","code":code})),
            other => {
                let code = gateway_unavailable(other)?;
                let decision = if code == "GATEWAY_DOCKER_OUTCOME_UNKNOWN" {
                    "unknown"
                } else {
                    "deny"
                };
                (GatewayUnavailable, json!({"code":code,"decision":decision}))
            }
        },
        "security.pattern_scanner" if row["decision"] == "deny" => {
            let direction = d["direction"]
                .as_str()
                .filter(|v| matches!(*v, "request" | "response"));
            let outcome = d["outcome"]
                .as_str()
                .filter(|v| matches!(*v, "match_blocked" | "inspection_error"));
            (
                Denied,
                json!({"decision":"deny","direction":direction,"outcome":outcome}),
            )
        }
        "gateway.refresh_failed" if row["decision"] == "deny" => {
            (Denied, json!({"decision":"deny"}))
        }
        "security.test_context"
        | "security.credential_guard"
        | "security.network_guard"
        | "gateway.deny" => {
            let decision = row["decision"].as_str()?;
            let finding = match (event, decision, d["reason"].as_str()) {
                ("security.test_context", "deny", Some("missing_context")) => MissingContext,
                ("security.test_context", "deny", Some("malformed_context")) => MalformedContext,
                (_, "deny", _) => Denied,
                (_, "require_approval", _) => Approval,
                (_, "budget_exceeded", _) => Budget,
                _ => return None,
            };
            let mut item = json!({"decision":decision});
            if event == "gateway.deny"
                && let Some(
                    code @ ("CREDENTIAL_NOT_FOUND"
                    | "VAULT_LOCKED"
                    | "VAULT_ABSENT"
                    | "VAULT_UNAVAILABLE"
                    | "PROVIDER_UNAVAILABLE"
                    | "PROVIDER_REJECTED"
                    | "PROVIDER_TIMEOUT"
                    | "PROVIDER_INVALID_VALUE"),
                ) = d["code"].as_str()
            {
                item["code"] = json!(code);
            }
            if decision == "budget_exceeded" {
                let budget = &d["budget"];
                if let Some(kind @ ("network_request" | "network_connect" | "credential_use")) =
                    budget["kind"].as_str()
                {
                    item["budget_kind"] = json!(kind);
                }
                if let Some(
                    scope @ ("global"
                    | "destination"
                    | "destination_port"
                    | "destination_credential_type"),
                ) = budget["scope"].as_str()
                {
                    item["budget_scope"] = json!(scope);
                }
            }
            (finding, item)
        }
        _ => return None,
    };
    fields["finding"] = json!(finding.id());
    fields["next"] = json!(finding.next());
    fields["source"] = json!(event);
    fields["instance_id"] = json!(instance);
    fields["runtime_id"] = json!(runtime);
    fields["request_id"] = json!(request);
    fields["agent"] = json!(identifier(&row["agent"]));
    fields["sandbox_run_id"] = json!(identifier(&d["sandbox_run"]["run_id"]));
    fields["ts"] = row["ts"].clone();
    Some(fields)
}

/// Caller-provided correlation only. Never valid as a proxy request ID.
pub fn valid_attempt_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Check cumulative boundaries as a prefix and copy only content-free scalars.
pub(crate) fn publication(d: &Value) -> Option<Value> {
    let boundaries = [
        "prepared_ms",
        "publishing_ms",
        "submitted_ms",
        "acknowledged_ms",
    ];
    let stage = d["stage"].as_str()?;
    let count = match stage {
        "authorize" | "read_body" | "prepare" => 0,
        "validate" => 1,
        "submit" => 2,
        "ack" => 3,
        "projection" | "complete" => 4,
        _ => return None,
    };
    let elapsed = d["elapsed_ms"].as_u64()?;
    let cancelled = d["cancelled"].as_bool()?;
    if (stage == "complete" && cancelled) || (stage == "projection" && !cancelled) {
        return None;
    }
    let mut item = json!({"stage":stage,"elapsed_ms":elapsed,"cancelled":cancelled,
        "client_receipt":"unknown","peer_visibility":"unknown"});
    if let Some(id) = d.get("attempt_id") {
        item["attempt_id"] = json!(id.as_str().filter(|id| valid_attempt_id(id))?);
    }
    let mut last = 0;
    for (i, key) in boundaries.iter().enumerate() {
        if i < count {
            let ms = d[*key].as_u64().filter(|v| (last..=elapsed).contains(v))?;
            item[*key] = json!(ms);
            last = ms;
        } else if !d[*key].is_null() {
            return None;
        }
    }
    if count > 0 {
        let id = d["message_id"].as_str()?;
        let suffix = id.strip_prefix("msg-")?;
        if suffix.len() != 32 || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        item["message_id"] = json!(id);
    } else if !d["message_id"].is_null() {
        return None;
    }
    if count == 4 {
        item["sequence"] = json!(d["sequence"].as_u64().filter(|s| *s > 0)?);
    } else if !d["sequence"].is_null() {
        return None;
    }
    if stage == "complete" {
        item["attention"] = json!(
            d["attention"]
                .as_str()
                .filter(|s| matches!(*s, "ready" | "pending" | "lost"))?
        );
    } else if !d["attention"].is_null() {
        return None;
    }
    Some(item)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepared_status_alone_never_identifies_the_producer() {
        for status in [428, 429, 503] {
            let mut row = json!({"event":"traffic.flow","request_id":"r","details":{
                "instance_id":"i","runtime_id":"p","prepared_status":status
            }});
            assert_eq!(project(&row).unwrap()["finding"], "prepared");
            row["details"]["upstream_status"] = json!(status);
            assert_eq!(project(&row).unwrap()["finding"], "upstream");
            row["details"]["first_failure"] = json!({"stage":"connect","category":"timeout"});
            assert_eq!(project(&row).unwrap()["finding"], "failure");
            row["details"]["runtime_id"] = Value::Null;
            assert!(project(&row).is_none());
        }
    }

    #[test]
    fn unknown_reasons_do_not_escape_or_become_context_prompts() {
        let mut row = json!({"event":"security.test_context","decision":"deny","request_id":"r",
            "details":{"instance_id":"i","runtime_id":"p","reason":"private"}});
        let fact = project(&row).unwrap();
        assert_eq!(fact["finding"], "denied");
        assert!(!fact.to_string().contains("private"));
        row["details"]["reason"] = json!("missing_context");
        row["event"] = json!("security.network_guard");
        assert_eq!(project(&row).unwrap()["finding"], "denied");
    }
}
