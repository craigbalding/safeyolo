//! Explain access decisions from one scoped request. A prepared status selects
//! a family of rules, never a local control.
use serde_json::{Value, json};
use std::sync::LazyLock;

static RULES: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("access.json")).expect("shipped access rules")
});

const UNKNOWN: &str = "unresolved.access";
const CONFLICT: &str = "conflict.access";

fn gateway(status: u64, row: &Value) -> &'static str {
    let (expected, rule) = match row["code"].as_str().unwrap_or_default() {
        "GATEWAY_RISKY_ROUTE" if status == 428 => (428, "gateway.approval"),
        "GATEWAY_AUTH_REQUIRED" => (403, "gateway.auth_required"),
        "INVALID_TOKEN" => (403, "gateway.invalid_token"),
        "GATEWAY_ROUTE_CHALLENGE" => (403, "gateway.challenge"),
        "CREDENTIAL_NOT_FOUND" => (503, "gateway.credential_missing"),
        "GATEWAY_INJECTION_ERROR" => (503, "gateway.injection_failed"),
        "GATEWAY_REFRESH_UNAVAILABLE" => (503, "gateway.refresh_failed"),
        "VAULT_LOCKED" => (503, "gateway.vault_locked"),
        "VAULT_ABSENT" => (503, "gateway.vault_absent"),
        "VAULT_UNAVAILABLE" => (503, "gateway.vault_unavailable"),
        "PROVIDER_UNAVAILABLE"
        | "PROVIDER_REJECTED"
        | "PROVIDER_TIMEOUT"
        | "PROVIDER_INVALID_VALUE" => (503, "gateway.provider_failed"),
        _ if status == 403 => (403, "gateway.denied"),
        _ => return UNKNOWN,
    };
    if status == expected { rule } else { CONFLICT }
}

fn local(status: u64, row: &Value) -> &'static str {
    let source = row["source"].as_str().unwrap_or_default();
    let finding = row["finding"].as_str().unwrap_or_default();
    if source == "agent.api_response" {
        return match (status, finding) {
            (401, "auth_missing") => "agent_api.missing",
            (401, "auth_rejected") => "agent_api.rejected",
            (403, "denied") => "agent_api.denied",
            _ => CONFLICT,
        };
    }
    if finding == "approval" && row["decision"] == "require_approval" && status == 428 {
        return match source {
            "security.network_guard" => "network.approval",
            "security.credential_guard" => "credential.approval",
            _ => CONFLICT,
        };
    }
    if row["decision"] != "deny" {
        return CONFLICT;
    }
    match (status, source, finding) {
        (428, "security.test_context", "missing_context") => "context.missing",
        (428, "security.test_context", "malformed_context") => "context.malformed",
        (428, "security.test_context", "denied") => UNKNOWN,
        (403, "traffic.request_outcome", "admin_denied") => "admin.denied",
        (403, "security.network_guard", "denied") => "network.denied",
        (403, "security.credential_guard", "denied") => "credential.denied",
        (503, "gateway.refresh_failed", "denied") => "gateway.refresh_failed",
        (403 | 503, "gateway.deny", "denied")
        | (403 | 428 | 503, "traffic.request_outcome", "gateway_denied") => gateway(status, row),
        (403 | 502, "security.pattern_scanner", "denied") => {
            match (status, row["direction"].as_str(), row["outcome"].as_str()) {
                (403, Some("request"), Some("match_blocked")) => "scanner.request",
                (403, Some("request"), Some("inspection_error")) => "scanner.request_error",
                (502, Some("response"), Some("match_blocked")) => "scanner.response",
                (502, Some("response"), Some("inspection_error")) => "scanner.response_error",
                (_, None, _) | (_, _, None) => UNKNOWN,
                _ => CONFLICT,
            }
        }
        _ => CONFLICT,
    }
}

fn classify(flow: &Value, rows: &[&Value]) -> &'static str {
    let status = flow["prepared_status"].as_u64().unwrap_or_default();
    let mut decision = None;
    let mut progress = false;
    let mut seen_flow = false;
    for &row in rows {
        match (row["source"].as_str(), row["finding"].as_str()) {
            (_, Some("conflict")) => return CONFLICT,
            (Some("traffic.flow"), _) if !seen_flow && row["decision"].is_null() => {
                seen_flow = true
            }
            (Some("traffic.response_progress"), Some("progress")) => progress = true,
            (Some("traffic.flow"), _) => return CONFLICT,
            (Some("traffic.request_outcome"), Some("proxy_error"))
                if status == 502 && flow["stage"] == "parent_connect" => {}
            _ if decision.is_none() => decision = Some(row),
            _ => return CONFLICT,
        }
    }
    let Some(upstream) = flow.get("upstream_status") else {
        return UNKNOWN;
    };
    if !flow["hop_status"].is_null() || !flow["stage"].is_null() || !flow["category"].is_null() {
        if flow["stage"] == "local_policy"
            && flow["category"] == "denied"
            && flow["hop_status"].is_null()
            && upstream.is_null()
            && !progress
            && matches!(status, 403 | 428)
        {
            return match decision {
                Some(r)
                    if r["finding"] == "admin_denied"
                        || r["source"] == "security.network_guard" =>
                {
                    local(status, r)
                }
                None => UNKNOWN,
                _ => CONFLICT,
            };
        }
        return if flow["finding"] == "failure"
            && flow["stage"] == "parent_connect"
            && flow["category"] == "http_refusal"
            && flow["hop_status"] == 407
            && upstream.is_null()
            && !progress
            && decision.is_none()
            && (matches!(status, 200 | 502) || flow["prepared_status"].is_null())
        {
            "parent.407"
        } else {
            CONFLICT
        };
    }
    if flow["finding"] == "upstream" && upstream.is_number() {
        if let Some(row) = decision {
            // A response block replaces the upstream status after the request ran.
            return if status == 502 && row["source"] == "security.pattern_scanner" {
                local(status, row)
            } else {
                CONFLICT
            };
        }
        if upstream.as_u64() != Some(status) {
            return CONFLICT;
        }
        return match status {
            401 => "upstream.401",
            403 => "upstream.403",
            407 => "upstream.407",
            428 => "upstream.428",
            _ => UNKNOWN,
        };
    }
    if flow["finding"] != "prepared" || !upstream.is_null() || progress || status == 502 {
        return CONFLICT;
    }
    decision.map_or(UNKNOWN, |row| local(status, row))
}

pub(super) fn evaluate(rows: &[&Value]) -> Option<Value> {
    let flow = rows.iter().copied().find(|row| {
        row["source"] == "traffic.flow"
            // A 503 may describe a Docker follow-up check after the main write.
            && (row["hop_status"] == 407 && row["prepared_status"] != 503
                || match row["prepared_status"].as_u64() {
                    Some(401 | 403 | 407 | 428) => true,
                    Some(502) => rows
                        .iter()
                        .any(|r| r["source"] == "security.pattern_scanner"),
                    Some(503) => rows
                        .iter()
                        .any(|r| !matches!(local(503, r), UNKNOWN | CONFLICT)),
                    _ => false,
                })
    })?;
    let id = classify(flow, rows);
    let mut result = RULES[id].clone();
    result["id"] = json!(id);
    result["service_recovery"] = json!(false);
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(status: u64, upstream: Option<u64>) -> Value {
        json!({"source":"traffic.flow","prepared_status":status,"upstream_status":upstream,
            "finding":if upstream.is_some() {"upstream"} else {"prepared"}})
    }

    fn check(rows: &[&Value], expected: &str) {
        let result = evaluate(rows).unwrap();
        assert_eq!(result["id"], expected);
        assert_eq!(result["service_recovery"], false);
        for key in ["conclusion", "next"] {
            assert!(result[key].as_str().is_some_and(|s| !s.is_empty()));
        }
    }

    #[test]
    fn local_sources_require_their_own_decisions() {
        for (status, source, finding, id) in [
            (
                428,
                "security.test_context",
                "missing_context",
                "context.missing",
            ),
            (
                428,
                "security.test_context",
                "malformed_context",
                "context.malformed",
            ),
            (428, "security.test_context", "denied", UNKNOWN),
            (
                428,
                "security.network_guard",
                "approval",
                "network.approval",
            ),
            (
                428,
                "security.credential_guard",
                "approval",
                "credential.approval",
            ),
            (
                403,
                "traffic.request_outcome",
                "admin_denied",
                "admin.denied",
            ),
            (403, "security.network_guard", "denied", "network.denied"),
            (
                403,
                "security.credential_guard",
                "denied",
                "credential.denied",
            ),
        ] {
            let decision = if finding == "approval" {
                "require_approval"
            } else {
                "deny"
            };
            let fact = json!({"source":source,"finding":finding,"decision":decision});
            let prepared = flow(status, None);
            check(&[&fact, &prepared], id);
            check(&[&fact, &prepared, &fact], CONFLICT);
            check(&[&flow(status, Some(status)), &fact], CONFLICT);
        }
        for (status, finding, id) in [
            (401, "auth_missing", "agent_api.missing"),
            (401, "auth_rejected", "agent_api.rejected"),
            (403, "denied", "agent_api.denied"),
        ] {
            let fact = json!({"source":"agent.api_response","finding":finding});
            check(&[&flow(status, None), &fact], id);
        }
    }

    #[test]
    fn scanner_direction_changes_which_hop_must_have_responded() {
        let mut scanner = json!({"source":"security.pattern_scanner","finding":"denied",
            "decision":"deny","direction":"request","outcome":"match_blocked"});
        check(&[&flow(403, None), &scanner], "scanner.request");
        check(&[&flow(502, Some(403)), &scanner], CONFLICT);
        scanner["direction"] = json!("response");
        check(&[&flow(502, Some(403)), &scanner], "scanner.response");
        check(&[&flow(502, None), &scanner], CONFLICT);
        scanner["outcome"] = json!("inspection_error");
        check(&[&flow(502, Some(200)), &scanner], "scanner.response_error");
    }

    #[test]
    fn gateway_codes_are_specific_to_the_prepared_status() {
        let mut fact = json!({"source":"traffic.request_outcome","finding":"gateway_denied",
            "decision":"deny","code":"GATEWAY_ROUTE_CHALLENGE"});
        check(&[&flow(403, None), &fact], "gateway.challenge");
        fact["code"] = json!("GATEWAY_RISKY_ROUTE");
        check(&[&flow(428, None), &fact], "gateway.approval");
        check(&[&flow(403, None), &fact], "gateway.denied");
        fact["code"] = json!("GATEWAY_INJECTION_ERROR");
        check(&[&flow(503, None), &fact], "gateway.injection_failed");
        check(&[&flow(403, None), &fact], CONFLICT);
        let missing = json!({"source":"gateway.deny","finding":"denied",
            "decision":"deny","code":"CREDENTIAL_NOT_FOUND"});
        check(&[&flow(503, None), &missing], "gateway.credential_missing");
        for status in [200, 429, 502, 503] {
            assert!(evaluate(&[&flow(status, None)]).is_none());
        }
    }

    #[test]
    fn status_alone_never_identifies_the_hop() {
        for status in [401, 403, 407, 428] {
            check(&[&flow(status, None)], UNKNOWN);
            check(
                &[&flow(status, Some(status))],
                &format!("upstream.{status}"),
            );
            check(&[&flow(status, Some(200))], CONFLICT);
            check(
                &[&flow(status, Some(status)), &json!({"finding":"conflict"})],
                CONFLICT,
            );
        }
        let mut parent = json!({"source":"traffic.flow","finding":"failure","stage":"parent_connect",
            "category":"http_refusal","hop_status":407,"prepared_status":502,"upstream_status":null});
        check(&[&parent], "parent.407");
        parent["prepared_status"] = json!(200);
        check(&[&parent], "parent.407");
        parent["prepared_status"] = Value::Null;
        check(&[&parent], "parent.407");
        parent["stage"] = json!("connect");
        check(&[&parent], CONFLICT);
    }
}
