//! Attribute prepared server errors only to evidence from the same request.
use serde_json::{Value, json};
use std::sync::LazyLock;

static RULES: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("server.json")).expect("shipped server error rules")
});

const UNKNOWN: &str = "unresolved.server";
const CONFLICT: &str = "conflict.server";

// A deferred dial or the client handshake can fail after CONNECT admission.
// The inner HTTP exchange, if any, has a different request ID.
pub(super) fn connect_failure(flow: &Value) -> bool {
    flow["finding"] == "failure"
        && (flow["prepared_status"] == 200 || flow["prepared_status"].is_null())
        && matches!(
            flow["stage"].as_str(),
            Some(
                "dns"
                    | "direct_tcp"
                    | "parent_tcp"
                    | "parent_tls"
                    | "parent_connect"
                    | "parent_connection"
                    | "client_tls"
            )
        )
}

fn failure(flow: &Value) -> &'static str {
    let (Some(stage), Some(category)) = (flow["stage"].as_str(), flow["category"].as_str()) else {
        return UNKNOWN;
    };
    if stage == "parent_connect" && category == "http_refusal" {
        return match flow["hop_status"].as_u64() {
            None => UNKNOWN,
            Some(200..=299 | 407) => CONFLICT,
            Some(_) => "parent.http_refusal",
        };
    }
    if !flow["hop_status"].is_null() {
        return CONFLICT;
    }
    match (stage, category) {
        ("client_tls", _) if !connect_failure(flow) => CONFLICT,
        ("client_tls", "unknown_ca_alert") => "transport.client_trust",
        ("client_tls", "proxy_ca_unavailable" | "proxy_ca_invalid_time") => "transport.proxy_ca",
        ("client_tls", "certificate_setup_failed") => "transport.certificate_setup",
        ("client_tls", "transport_error") => "transport.client_tls",
        (
            "origin_tls" | "parent_tls",
            "unknown_issuer" | "certificate_name_mismatch" | "invalid_certificate",
        ) => "transport.certificate",
        ("origin_tls" | "parent_tls", "transport_error" | "unknown_ca_alert") => "transport.tls",
        (
            "dns" | "direct_tcp" | "parent_tcp" | "parent_connection" | "client_tls" | "parent_tls"
            | "origin_tls",
            "timed_out",
        ) => "transport.timeout",
        // A resolver error describes the lookup, never an attempted origin dial.
        (
            "dns",
            "transport_error"
            | "connection_refused"
            | "connection_reset"
            | "host_unreachable"
            | "network_unreachable",
        ) => "transport.dns",
        ("direct_tcp" | "parent_tcp", "connection_refused") => "transport.refused",
        ("direct_tcp" | "parent_tcp", "host_unreachable" | "network_unreachable") => {
            "transport.unreachable"
        }
        (
            "direct_tcp" | "parent_tcp" | "parent_connection" | "client_tls" | "parent_tls"
            | "origin_tls",
            "connection_reset",
        ) => "transport.reset",
        ("direct_tcp", "transport_error") => "transport.connect",
        ("parent_tcp" | "parent_connection", "transport_error") => "transport.parent",
        ("provider_connect", "transport_error") => "transport.provider",
        ("http_handshake" | "http_send_or_headers", "http_error") => "transport.http",
        ("gateway_approval", "identity_unavailable") if flow["prepared_status"] == 502 => {
            "gateway.approval_identity"
        }
        ("local_policy", "denied") if flow["prepared_status"] == 503 => UNKNOWN,
        _ => CONFLICT,
    }
}

fn local(status: u64, row: &Value) -> &'static str {
    match (status, row["source"].as_str(), row["finding"].as_str()) {
        (502 | 503, Some("agent.api_response"), Some("agent_unavailable")) => {
            match (row["status"].as_u64(), row["condition"].as_str()) {
                (Some(503), Some("coord_unavailable")) if status == 503 => "coord.unavailable",
                (Some(503), Some("coord_publish_unknown")) if status == 503 => {
                    "coord.publish_unknown"
                }
                (Some(s), None) if s == status => "agent_api.unavailable",
                (None, _) => UNKNOWN,
                _ => CONFLICT,
            }
        }
        _ if row["decision"] != "deny" => CONFLICT,
        (503, Some("security.circuit_breaker"), Some("circuit_blocked")) => {
            match row["state"].as_str() {
                Some("open") => "circuit.open",
                Some("half_open") => "circuit.half_open",
                None => UNKNOWN,
                _ => CONFLICT,
            }
        }
        (503, Some("traffic.request_outcome"), Some("policy_unresolved")) => "policy.unresolved",
        (503, Some("traffic.request_outcome"), Some("gateway_unavailable")) => {
            match row["code"].as_str() {
                Some("GATEWAY_CONFIGURATION_ERROR") => "gateway.configuration",
                Some("GATEWAY_COMPATIBILITY_ERROR") => "gateway.compatibility",
                Some("GATEWAY_IDENTITY_UNAVAILABLE") => "gateway.identity_unavailable",
                Some("GATEWAY_BODY_UNAVAILABLE") => "gateway.body_unavailable",
                _ => UNKNOWN,
            }
        }
        _ => CONFLICT,
    }
}

// Docker inspection GETs share the original recording. They can fail while
// opening the connection, but do not record HTTP send or handshake failures.
fn docker_check_failed(flow: &Value) -> bool {
    match flow["stage"].as_str() {
        Some("parent_connect") if flow["hop_status"] == 407 => flow["category"] == "http_refusal",
        Some("local_policy") => flow["category"] == "denied" && flow["hop_status"].is_null(),
        Some("provider_connect") => {
            flow["category"] == "transport_error" && flow["hop_status"].is_null()
        }
        Some(
            "dns" | "direct_tcp" | "parent_tcp" | "parent_tls" | "parent_connect"
            | "parent_connection" | "origin_tls",
        ) => !matches!(failure(flow), UNKNOWN | CONFLICT),
        _ => false,
    }
}

fn classify(flow: &Value, rows: &[&Value]) -> &'static str {
    let mut seen_flow = false;
    let mut decision = None;
    let mut progress = false;
    let mut proxy_error = false;
    for &row in rows {
        match (row["source"].as_str(), row["finding"].as_str()) {
            (_, Some("conflict")) => return CONFLICT,
            (Some("traffic.flow"), _) if !seen_flow && row["decision"].is_null() => {
                seen_flow = true
            }
            (Some("traffic.flow"), _) => return CONFLICT,
            (Some("traffic.response_progress"), Some("progress")) => progress = true,
            (Some("traffic.request_outcome"), Some("proxy_error")) => {
                if proxy_error || flow["prepared_status"] != 502 || row["decision"] != "error" {
                    return CONFLICT;
                }
                proxy_error = true;
            }
            _ if decision.is_none() => decision = Some(row),
            _ => return CONFLICT,
        }
    }
    if proxy_error && decision.is_some() {
        return CONFLICT;
    }
    let Some(upstream) = flow.get("upstream_status") else {
        return UNKNOWN;
    };
    let status = flow["prepared_status"].as_u64().unwrap_or_default();
    let failed = flow["finding"] == "failure";
    if !failed
        && (!flow["stage"].is_null()
            || !flow["category"].is_null()
            || !flow["hop_status"].is_null())
    {
        return CONFLICT;
    }
    if let Some(row) = decision
        && row["source"] == "traffic.request_outcome"
        && row["finding"] == "gateway_unavailable"
        && let Some(
            code @ ("GATEWAY_DOCKER_OUTCOME_UNKNOWN" | "GATEWAY_DOCKER_RECONCILIATION_REQUIRED"),
        ) = row["code"].as_str()
    {
        if status != 503 || progress || (failed && !docker_check_failed(flow)) {
            return CONFLICT;
        }
        return match (code, row["decision"].as_str()) {
            ("GATEWAY_DOCKER_OUTCOME_UNKNOWN", Some("unknown"))
                if matches!(upstream.as_u64(), Some(200..=299))
                    && (failed || flow["finding"] == "upstream") =>
            {
                "gateway.docker_outcome_unknown"
            }
            ("GATEWAY_DOCKER_RECONCILIATION_REQUIRED", Some("deny"))
                if upstream.is_null() && (failed || flow["finding"] == "prepared") =>
            {
                "gateway.docker_reconciliation"
            }
            _ => CONFLICT,
        };
    }
    if failed {
        if !upstream.is_null() || progress {
            return CONFLICT;
        }
        return match decision {
            None if matches!(status, 503 | 504) && flow["stage"] != "local_policy" => CONFLICT,
            None => failure(flow),
            Some(row)
                if flow["stage"] == "local_policy"
                    && flow["category"] == "denied"
                    && flow["hop_status"].is_null()
                    && row["finding"] == "policy_unresolved" =>
            {
                local(status, row)
            }
            _ => CONFLICT,
        };
    }
    if flow["finding"] == "upstream" && upstream.is_number() {
        // A local error can replace a received response with the same status.
        if proxy_error {
            return "proxy.response_failed";
        }
        if decision.is_some() || upstream.as_u64() != Some(status) {
            return CONFLICT;
        }
        return match status {
            502 => "upstream.502",
            503 => "upstream.503",
            504 => "upstream.504",
            _ => UNKNOWN,
        };
    }
    if flow["finding"] != "prepared" || !upstream.is_null() || progress {
        return CONFLICT;
    }
    decision.map_or(UNKNOWN, |row| local(status, row))
}

pub(super) fn evaluate(rows: &[&Value]) -> Option<Value> {
    let flow = rows.iter().copied().find(|row| {
        row["source"] == "traffic.flow"
            && (matches!(row["prepared_status"].as_u64(), Some(502..=504))
                || connect_failure(row) && row["hop_status"] != 407)
    })?;
    let id = classify(flow, rows);
    let mut result = RULES[id].clone();
    result["id"] = json!(id);
    result["service_recovery"] = json!(false);
    if id != UNKNOWN && id != CONFLICT && flow["finding"] == "failure" {
        result["stage"] = flow["stage"].clone();
        result["category"] = flow["category"].clone();
        if let Some(route) = flow.get("route") {
            result["route"] = route.clone();
        }
        if let Some(status) = flow["hop_status"].as_u64() {
            result["hop_status"] = json!(status);
        }
    }
    if matches!(id, "circuit.open" | "circuit.half_open")
        && let Some(seconds) = rows
            .iter()
            .find(|r| r["source"] == "security.circuit_breaker")
            .and_then(|r| r["retry_after_seconds"].as_u64())
    {
        result["retry_after_seconds"] = json!(seconds);
    }
    Some(result)
}

pub(super) fn publication(fact: &Value, conflict: bool) -> Option<Value> {
    let id = match fact["stage"].as_str()? {
        _ if conflict => "coord.publish_conflict",
        "authorize" | "read_body" | "prepare" | "validate" if fact["cancelled"] == true => {
            "coord.publish_interrupted"
        }
        "submit" | "ack" => "coord.publish_unknown",
        "projection" => "coord.acknowledged",
        "complete" if fact["attention"] != "ready" => "coord.attention_incomplete",
        _ => return None,
    };
    let mut item = RULES[id].clone();
    item["id"] = json!(id);
    item["service_recovery"] = json!(false);
    item["ts"] = fact["ts"].clone();
    if !conflict {
        for key in [
            "stage",
            "attempt_id",
            "client_receipt",
            "peer_visibility",
            "message_id",
            "sequence",
            "cancelled",
            "elapsed_ms",
            "attention",
        ] {
            if let Some(value) = fact.get(key) {
                item[key] = value.clone();
            }
        }
    }
    Some(item)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prepared(status: u64) -> Value {
        json!({"source":"traffic.flow","finding":"prepared","prepared_status":status,"upstream_status":null})
    }

    fn check(rows: &[&Value], id: &str) -> Value {
        let result = evaluate(rows).unwrap();
        assert_eq!(result["id"], id);
        assert!(result["conclusion"].is_string() && result["next"].is_string());
        assert_eq!(result["service_recovery"], false);
        result
    }

    #[test]
    fn upstream_requires_agreement_and_no_competing_decision() {
        let progress = json!({"source":"traffic.response_progress","finding":"progress"});
        let veto = json!({"finding":"conflict"});
        for status in 502..=504 {
            let mut flow = prepared(status);
            check(&[&flow], UNKNOWN);
            check(&[&flow, &progress], CONFLICT);
            flow["finding"] = json!("upstream");
            flow["upstream_status"] = json!(status);
            check(&[&progress, &flow], &format!("upstream.{status}"));
            check(&[&flow, &flow], CONFLICT);
            check(&[&flow, &veto], CONFLICT);
            flow["upstream_status"] = json!(200);
            check(&[&flow], CONFLICT);
        }
        assert!(evaluate(&[&prepared(500)]).is_none());
    }

    #[test]
    fn circuit_state_and_delay_are_recorded_observations() {
        let mut flow = prepared(503);
        let mut circuit = json!({"source":"security.circuit_breaker","finding":"circuit_blocked",
            "decision":"deny","state":"open","retry_after_seconds":15});
        assert!(evaluate(&[&circuit]).is_none());
        let result = check(&[&flow, &circuit], "circuit.open");
        assert_eq!(result["retry_after_seconds"], 15);
        circuit["state"] = json!("half_open");
        circuit["retry_after_seconds"] = json!(1.5);
        let result = check(&[&circuit, &flow], "circuit.half_open");
        assert!(result.get("retry_after_seconds").is_none());
        check(&[&flow, &circuit, &circuit], CONFLICT);
        check(&[&prepared(502), &circuit], CONFLICT);
        flow.as_object_mut().unwrap().remove("upstream_status");
        check(&[&flow, &circuit], UNKNOWN);
        flow["upstream_status"] = json!(503);
        flow["finding"] = json!("upstream");
        check(&[&flow, &circuit], CONFLICT);
    }

    #[test]
    fn gateway_and_api_require_matching_local_evidence() {
        let flow = prepared(503);
        for (code, id) in [
            ("GATEWAY_CONFIGURATION_ERROR", "gateway.configuration"),
            ("GATEWAY_COMPATIBILITY_ERROR", "gateway.compatibility"),
            (
                "GATEWAY_IDENTITY_UNAVAILABLE",
                "gateway.identity_unavailable",
            ),
            ("GATEWAY_BODY_UNAVAILABLE", "gateway.body_unavailable"),
            (
                "GATEWAY_DOCKER_RECONCILIATION_REQUIRED",
                "gateway.docker_reconciliation",
            ),
        ] {
            let row = json!({"source":"traffic.request_outcome","finding":"gateway_unavailable",
                "decision":"deny","code":code});
            check(&[&flow, &row], id);
        }
        for status in [502, 503] {
            let api = json!({"source":"agent.api_response","finding":"agent_unavailable","status":status});
            check(&[&prepared(status), &api], "agent_api.unavailable");
            check(&[&prepared(504), &api], CONFLICT);
        }
        let policy = json!({"source":"traffic.request_outcome","finding":"policy_unresolved","decision":"deny"});
        check(&[&flow, &policy], "policy.unresolved");
        let denied = json!({"source":"traffic.flow","finding":"failure","prepared_status":503,
            "upstream_status":null,"stage":"local_policy","category":"denied"});
        check(&[&denied, &policy], "policy.unresolved");
        check(&[&denied], UNKNOWN);
    }

    #[test]
    fn coord_requires_the_specific_local_api_condition() {
        for (condition, id) in [
            ("coord_unavailable", "coord.unavailable"),
            ("coord_publish_unknown", "coord.publish_unknown"),
        ] {
            let mut api = json!({"source":"agent.api_response","finding":"agent_unavailable",
                "status":503,"condition":condition});
            check(&[&prepared(503), &api], id);
            api["status"] = json!(502);
            check(&[&prepared(502), &api], CONFLICT);
        }
    }

    #[test]
    fn proxy_error_distinguishes_a_local_502_even_when_upstream_also_sent_502() {
        let error =
            json!({"source":"traffic.request_outcome","finding":"proxy_error","decision":"error"});
        let api = json!({"source":"agent.api_response","finding":"agent_unavailable","status":502});
        check(&[&prepared(502), &error], UNKNOWN);
        check(&[&prepared(503), &error], CONFLICT);
        check(&[&prepared(502), &api, &error], CONFLICT);
        let mut flow = json!({"source":"traffic.flow","finding":"failure","prepared_status":502,
            "upstream_status":null,"stage":"direct_tcp","category":"connection_refused"});
        check(&[&flow, &error], "transport.refused");
        flow["stage"] = json!("parent_connect");
        flow["category"] = json!("http_refusal");
        flow["hop_status"] = json!(403);
        check(&[&flow, &error], "parent.http_refusal");
        for upstream in [200, 502] {
            let flow = json!({"source":"traffic.flow","finding":"upstream",
                "prepared_status":502,"upstream_status":upstream});
            check(&[&error, &flow], "proxy.response_failed");
            check(&[&error, &flow, &api], CONFLICT);
            check(&[&flow, &error, &error], CONFLICT);
        }
    }

    #[test]
    fn docker_outcome_unknown_replaces_an_upstream_response() {
        let row = json!({"source":"traffic.request_outcome","finding":"gateway_unavailable",
            "decision":"unknown","code":"GATEWAY_DOCKER_OUTCOME_UNKNOWN"});
        let mut flow = json!({"source":"traffic.flow","finding":"upstream",
            "prepared_status":503,"upstream_status":201});
        check(&[&flow], CONFLICT);
        check(&[&flow, &row], "gateway.docker_outcome_unknown");
        check(&[&prepared(503), &row], CONFLICT);
        flow["upstream_status"] = json!(409);
        check(&[&flow, &row], CONFLICT);
    }

    #[test]
    fn docker_inspection_can_fail_before_or_after_the_main_request() {
        let confirm = json!({"source":"traffic.request_outcome","finding":"gateway_unavailable",
            "decision":"unknown","code":"GATEWAY_DOCKER_OUTCOME_UNKNOWN"});
        let reconcile = json!({"source":"traffic.request_outcome","finding":"gateway_unavailable",
            "decision":"deny","code":"GATEWAY_DOCKER_RECONCILIATION_REQUIRED"});
        let mut flow = json!({"source":"traffic.flow","finding":"failure","prepared_status":503,
            "upstream_status":201,"stage":"direct_tcp","category":"connection_refused"});
        let result = check(&[&flow, &confirm], "gateway.docker_outcome_unknown");
        assert_eq!(result["stage"], "direct_tcp");
        assert_eq!(result["category"], "connection_refused");
        check(&[&flow, &reconcile], CONFLICT);
        check(&[&flow, &confirm, &json!({"finding":"conflict"})], CONFLICT);
        flow["upstream_status"] = json!(500);
        check(&[&flow, &confirm], CONFLICT);
        flow["upstream_status"] = Value::Null;
        let result = check(&[&reconcile, &flow], "gateway.docker_reconciliation");
        assert_eq!(result["category"], "connection_refused");
        check(&[&flow, &confirm], CONFLICT);
        check(&[&flow], CONFLICT);
        flow["prepared_status"] = json!(504);
        check(&[&flow], CONFLICT);
        check(&[&flow, &reconcile], CONFLICT);
        flow["prepared_status"] = json!(503);
        flow["stage"] = json!("http_send_or_headers");
        flow["category"] = json!("http_error");
        check(&[&flow, &reconcile], CONFLICT);
    }

    #[test]
    fn first_failure_keeps_the_stage_separate_from_the_category() {
        for (stage, category, id) in [
            ("direct_tcp", "connection_refused", "transport.refused"),
            ("direct_tcp", "host_unreachable", "transport.unreachable"),
            ("parent_tcp", "network_unreachable", "transport.unreachable"),
            ("direct_tcp", "timed_out", "transport.timeout"),
            ("direct_tcp", "transport_error", "transport.connect"),
            ("dns", "transport_error", "transport.dns"),
            ("dns", "connection_refused", "transport.dns"),
            ("dns", "timed_out", "transport.timeout"),
            ("parent_tcp", "transport_error", "transport.parent"),
            ("parent_tls", "unknown_issuer", "transport.certificate"),
            (
                "origin_tls",
                "certificate_name_mismatch",
                "transport.certificate",
            ),
            ("origin_tls", "unknown_ca_alert", "transport.tls"),
            ("origin_tls", "transport_error", "transport.tls"),
            ("parent_connection", "connection_reset", "transport.reset"),
            ("provider_connect", "transport_error", "transport.provider"),
            ("http_send_or_headers", "http_error", "transport.http"),
            (
                "gateway_approval",
                "identity_unavailable",
                "gateway.approval_identity",
            ),
        ] {
            let mut flow = json!({"source":"traffic.flow","finding":"failure","prepared_status":502,
                "upstream_status":null,"stage":stage,"category":category});
            let result = check(&[&flow], id);
            assert_eq!(result["stage"], stage);
            assert_eq!(result["category"], category);
            flow["upstream_status"] = json!(502);
            check(&[&flow], CONFLICT);
        }
    }

    #[test]
    fn connect_admission_precedes_the_dial_or_client_handshake_failure() {
        for (stage, category, id) in [
            ("parent_tcp", "timed_out", "transport.timeout"),
            ("client_tls", "transport_error", "transport.client_tls"),
            ("client_tls", "unknown_ca_alert", "transport.client_trust"),
            (
                "client_tls",
                "certificate_setup_failed",
                "transport.certificate_setup",
            ),
            ("client_tls", "proxy_ca_invalid_time", "transport.proxy_ca"),
            ("client_tls", "proxy_ca_unavailable", "transport.proxy_ca"),
        ] {
            let mut flow = json!({"source":"traffic.flow","finding":"failure","prepared_status":200,
                "upstream_status":null,"route":"parent","stage":stage,"category":category});
            let result = check(&[&flow], id);
            assert_eq!(result["route"], "parent");
            assert_eq!(result["category"], category);
            flow["upstream_status"] = json!(200);
            check(&[&flow], CONFLICT);
            flow["upstream_status"] = Value::Null;
            flow["category"] = json!("unknown_issuer");
            check(&[&flow], CONFLICT);
        }
        assert!(evaluate(&[&prepared(200)]).is_none());
    }

    #[test]
    fn parent_connect_refusal_needs_a_non_success_hop_status() {
        let mut flow = json!({"source":"traffic.flow","finding":"failure","stage":"parent_connect",
            "category":"http_refusal","prepared_status":502,"upstream_status":null});
        check(&[&flow], UNKNOWN);
        flow["hop_status"] = json!(200);
        check(&[&flow], CONFLICT);
        flow["hop_status"] = json!(504);
        for status in [json!(502), json!(200), Value::Null] {
            flow["prepared_status"] = status;
            let result = check(&[&flow], "parent.http_refusal");
            assert_eq!(result["hop_status"], 504);
        }
    }
}
