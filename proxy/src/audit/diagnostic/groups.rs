//! Only a flow and canonical decisions can attribute a status. Body progress
//! can be observed independently, including while a flow is still pending.
use super::{access, http429, identifier, project, server};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Scope {
    instance: String,
    runtime: String,
    request: String,
    agent: String,
    run: Option<String>,
}

impl Scope {
    fn new(row: &Value) -> Option<Self> {
        let d = &row["details"];
        let agent = identifier(&row["agent"])?;
        let run = if d["sandbox_run"].is_null() {
            None
        } else {
            if d["sandbox_run"]["agent"] != agent {
                return None;
            }
            Some(identifier(&d["sandbox_run"]["run_id"])?.to_owned())
        };
        Some(Self {
            instance: identifier(&d["instance_id"])?.to_owned(),
            runtime: identifier(&d["runtime_id"])?.to_owned(),
            request: identifier(&row["request_id"])?.to_owned(),
            agent: agent.to_owned(),
            run,
        })
    }
}

#[derive(Default)]
struct Group {
    indices: Vec<usize>,
    client: Option<String>,
    sandbox_agent: Option<String>,
    conflict: bool,
    response: Option<u64>,
    prepared: Option<u64>,
    upstream: Option<u64>,
    local_endpoint: bool,
    outcome: Option<&'static str>,
    blocker: Option<&'static str>,
    evaluations: [bool; 2],
    blocked: [bool; 2],
}

const GUARDS: [(&str, &str); 2] = [
    ("security.network_guard", "network-guard"),
    ("security.credential_guard", "credential-guard"),
];

impl Group {
    fn status(&mut self, value: Option<u64>) {
        self.conflict |= value.is_none_or(|s| *self.prepared.get_or_insert(s) != s);
    }

    fn observe(&mut self, row: &Value, projected: bool) {
        let d = &row["details"];
        let name = row["event"].as_str().unwrap_or_default();
        let decision = row["decision"].as_str();
        if let Some(id) = d["sandbox_run"]["agent_id"].as_str() {
            self.conflict |= self.sandbox_agent.get_or_insert_with(|| id.to_owned()) != id;
        }
        if decision == Some("budget_exceeded")
            && let (Some(method), Some(kind)) = (d["method"].as_str(), d["budget"]["kind"].as_str())
            && kind != "credential_use"
        {
            self.conflict |= method.eq_ignore_ascii_case("CONNECT") != (kind == "network_connect");
        }
        for field in ["client_connection_id", "connection_id"] {
            if field == "connection_id"
                && name == "network.connection"
                && d["leg"] != "client_to_proxy"
            {
                continue;
            }
            if let Some(id) = d[field].as_str() {
                self.conflict |= self.client.get_or_insert_with(|| id.to_owned()) != id;
            }
        }
        match name {
            "traffic.flow" => {
                self.conflict |= decision.is_some();
                if d["response_progress"]["phase"] == "terminal" {
                    if let Some(status) = d["upstream_status"].as_u64() {
                        self.conflict |= *self.upstream.get_or_insert(status) != status;
                    }
                }
                // Only a recorded route can contradict a route-specific stage.
                if let Some(route) = d["route"].as_str() {
                    self.conflict |= match d["first_failure"]["stage"].as_str() {
                        Some("direct_tcp") => route != "direct",
                        Some(
                            "parent_tcp" | "parent_connect" | "parent_connection" | "parent_tls",
                        ) => route != "parent",
                        Some("provider_connect") => route != "provider",
                        _ => false,
                    };
                }
            }
            "traffic.response" | "traffic.request_outcome" => {
                // The response hook can run before a scanner replaces the response.
                if name == "traffic.response" && d["blocked_by"].is_null() {
                    self.conflict |= d["status"]
                        .as_u64()
                        .is_none_or(|s| *self.response.get_or_insert(s) != s);
                } else {
                    self.status(d["status"].as_u64());
                }
                self.local_endpoint |= d["coverage"] == "local_endpoint";
                if let Some(code) = d["gateway_code"]
                    .as_str()
                    .and_then(super::gateway_unavailable)
                {
                    self.conflict |= d["status"] != 503
                        || if code == "GATEWAY_DOCKER_OUTCOME_UNKNOWN" {
                            d["decision"] != "unknown" || decision.is_some()
                        } else {
                            d["decision"] != "deny" || decision != Some("deny")
                        };
                }
                if d["policy_unresolved"] == true {
                    self.conflict |= d["status"] != 503
                        || decision != Some("deny")
                        || !d["gateway_code"].is_null();
                }
                for value in [decision, d["decision"].as_str()].into_iter().flatten() {
                    let expected = match value {
                        "allow" => "allow",
                        "deny" => "deny",
                        "local" => "local",
                        "unknown" if d["gateway_code"] == "GATEWAY_DOCKER_OUTCOME_UNKNOWN" => {
                            "unknown"
                        }
                        "error" if d["status"] == 502 => "error",
                        "route_challenge" if d["status"] == 403 && d["gateway_code"].is_null() => {
                            "deny"
                        }
                        _ => {
                            self.conflict = true;
                            continue;
                        }
                    };
                    self.conflict |= *self.outcome.get_or_insert(expected) != expected;
                }
                if let Some(owner) = d["blocked_by"].as_str() {
                    let source = match owner {
                        "network-guard" => "security.network_guard",
                        "credential-guard" => "security.credential_guard",
                        "test-context" => "security.test_context",
                        "pattern-scanner" => "security.pattern_scanner",
                        "service-gateway" => "gateway",
                        "admin-shield" => "admin-shield",
                        "agent-api" | "agent-api-request-guard" => "agent.api_response",
                        "circuit-breaker" => "security.circuit_breaker",
                        "policy-checks" => "policy-checks",
                        _ => {
                            self.conflict = true;
                            return;
                        }
                    };
                    self.conflict |= *self.blocker.get_or_insert(source) != source;
                }
            }
            "traffic.response_progress" => {
                if !d["prepared_status"].is_null() {
                    self.status(d["prepared_status"].as_u64());
                }
                if let Some(status) = d["upstream_status"].as_u64() {
                    self.conflict |= *self.upstream.get_or_insert(status) != status;
                }
            }
            "security.network_guard.evaluated" | "security.credential_guard.evaluated" => {
                let index = usize::from(name == "security.credential_guard.evaluated");
                self.evaluations[index] = true;
                if d["outcome"] == "blocked" {
                    let owner = &d["metadata"]["blocked_by"];
                    self.conflict |=
                        self.blocked[index] || (!owner.is_null() && owner != GUARDS[index].1);
                    self.blocked[index] = true;
                    let effect = if index == 0 {
                        self.status(d["trace"]["status"].as_u64());
                        self.conflict |= d["trace"]["outcome"] != "blocked";
                        d["pdp"]["effect"].as_str()
                    } else {
                        d["evaluations"]
                            .as_array()
                            .and_then(|a| a.last())
                            .and_then(|last| last["effect"].as_str())
                    };
                    match effect {
                        Some("budget_exceeded") => self.status(Some(429)),
                        None if index == 0 && d["pdp"].is_null() => self.status(Some(403)),
                        Some("error") if index == 0 => self.status(Some(403)),
                        Some("deny") => self.status(Some(403)),
                        Some("require_approval" | "prompt") => self.status(Some(428)),
                        _ => self.conflict = true,
                    }
                }
            }
            "security.network_guard" if decision == Some("budget_exceeded") => {
                self.conflict |= d["decision_type"] != "rate_limited";
            }
            "security.credential_guard" if decision == Some("budget_exceeded") => {
                self.conflict |= d["reason"] != "budget_exceeded";
            }
            "agent.api_response" => {
                self.status(d["status"].as_u64());
                self.conflict |= !projected && d["status"] != 200;
            }
            "gateway.host_refused" => self.conflict = true,
            _ if projected => {}
            _ => {
                self.conflict |= matches!(
                    decision,
                    Some("deny" | "require_approval" | "budget_exceeded")
                )
            }
        }
    }

    fn evaluate(&self, facts: &[Value]) -> Option<Value> {
        let mut rows: Vec<_> = self.indices.iter().map(|&i| &facts[i]).collect();
        // The publish record is independent of the final HTTP exchange. A
        // cancelled operation may have neither an API response nor a flow.
        if let Some(i) = rows
            .iter()
            .position(|row| row["source"] == "coord.publish_progress")
        {
            let publish = rows.remove(i);
            let status = match publish["stage"].as_str() {
                Some("submit" | "ack") => Some(503),
                Some("projection" | "complete") => Some(200),
                _ => None,
            };
            let inconsistent = |s| status.map_or(s == 200, |expected| expected != s);
            // The local HTTP handler prepares 502 when the sender closes
            // during body collection. This agrees with pre-publish interruption.
            let body_error = publish["stage"] == "read_body"
                && publish["cancelled"] == true
                && self.local_endpoint
                && self.prepared == Some(502)
                && self.outcome == Some("error");
            let mut flow_seen = false;
            let mut api_seen = false;
            let conflict = self.conflict
                || self.upstream.is_some()
                || self.outcome.is_some_and(|o| o != "local") && !body_error
                || self.prepared.is_some_and(inconsistent)
                || self.response.is_some_and(inconsistent)
                || self.blocked.contains(&true)
                || self.blocker.is_some_and(|b| b != "agent.api_response")
                || rows.iter().any(|row| match row["source"].as_str() {
                    Some("traffic.flow") => {
                        std::mem::replace(&mut flow_seen, true)
                            || row["finding"] == "failure"
                            || !row["upstream_status"].is_null()
                            || row["prepared_status"].as_u64().is_some_and(inconsistent)
                    }
                    Some("agent.api_response") => {
                        std::mem::replace(&mut api_seen, true)
                            || (row["condition"] == "coord_publish_unknown")
                                != (status == Some(503))
                    }
                    Some("traffic.request_outcome") if row["finding"] == "proxy_error" => {
                        !body_error
                    }
                    Some("coord.send_received") => row["attempt_id"] != publish["attempt_id"],
                    Some("traffic.response_progress") => false,
                    _ => true,
                });
            if let Some(mut item) = server::publication(publish, conflict) {
                if !conflict
                    && let Some(flow) = rows.iter().find(|row| row["source"] == "traffic.flow")
                {
                    item["prepared_status"] = flow["prepared_status"].clone();
                }
                return Some(item);
            }
        }
        // An arrival alone says nothing about the HTTP status or publication.
        rows.retain(|row| row["source"] != "coord.send_received");
        let Some(flow) = rows.iter().copied().find(|r| {
            r["source"] == "traffic.flow"
                && (matches!(
                    r["prepared_status"].as_u64(),
                    Some(401 | 403 | 407 | 428 | 429 | 502 | 503 | 504)
                ) || r["hop_status"] == 407
                    || server::connect_failure(r))
        }) else {
            // Response progress can precede a final flow. A local block or
            // inconsistent status still vetoes an ordinary upstream exchange.
            let conflict = self.conflict
                || self.local_endpoint
                || self.blocker.is_some()
                || self.blocked.contains(&true)
                || self.outcome.is_some_and(|o| o != "allow")
                || self.response.is_some_and(|s| self.upstream != Some(s))
                || self.prepared.is_some_and(|s| self.upstream != Some(s));
            return super::progress::evaluate(&rows, conflict);
        };
        let guard = rows
            .iter()
            .find(|r| {
                r["source"] != "traffic.flow"
                    && r["source"] != "traffic.response_progress"
                    && r["finding"] != "proxy_error"
            })
            .map(|r| match r["source"].as_str().unwrap_or_default() {
                "traffic.request_outcome" if r["finding"] == "policy_unresolved" => "policy-checks",
                "traffic.request_outcome" if r["finding"] == "admin_denied" => "admin-shield",
                "traffic.request_outcome" | "gateway.deny" | "gateway.refresh_failed" => "gateway",
                name => name,
            });
        let response_block = self.outcome == Some("error") && flow["upstream_status"].is_number()
            || guard == Some("security.pattern_scanner") && flow["prepared_status"] == 502
            || rows
                .iter()
                .any(|r| r["code"] == "GATEWAY_DOCKER_OUTCOME_UNKNOWN");
        let upstream = flow["upstream_status"].is_number() && !response_block;
        let agent_api = guard == Some("agent.api_response");
        // A truncated prefix can remove the guard decision while leaving a
        // consistent local denial. Missing proof is different from a conflict.
        let veto = json!({"finding":"conflict"});
        if self.conflict
            || self.prepared.is_some_and(|s| flow["prepared_status"] != s)
            || self.upstream.is_some_and(|s| flow["upstream_status"] != s)
            || self.response.is_some_and(|s| {
                if response_block {
                    flow["upstream_status"] != s
                } else {
                    flow["prepared_status"] != s
                }
            })
            || self.outcome == Some("error") && guard.is_some()
            || self.outcome == Some("unknown") && !response_block
            || self.local_endpoint && upstream
            || self.outcome == Some("local")
                && !agent_api
                && (guard.is_some() || upstream || flow["prepared_status"] == 429)
            || self.outcome == Some("deny") && (upstream || agent_api)
            || server::connect_failure(flow) && self.outcome.is_some_and(|o| o != "allow")
            || self.outcome == Some("allow")
                && !(server::connect_failure(flow) && flow["prepared_status"] == 200)
                && flow.get("upstream_status").is_some_and(Value::is_null)
            || self
                .blocker
                .is_some_and(|b| upstream || guard.is_some_and(|g| g != b))
            || self.blocked == [true, true]
            || GUARDS.iter().enumerate().any(|(i, (source, _))| {
                self.blocked[i] && (upstream || self.blocker.is_some_and(|b| b != *source))
                    || self.evaluations[i]
                        && guard.is_some_and(|g| self.blocked[i] != (g == *source))
            })
        {
            rows.push(&veto);
        }
        let mut item = if flow["prepared_status"] == 429 {
            http429::evaluate(&rows)
        } else {
            access::evaluate(&rows).or_else(|| server::evaluate(&rows))
        }?;
        item["ts"] = flow["ts"].clone();
        item["prepared_status"] = flow["prepared_status"].clone();
        Some(item)
    }
}

/// Accumulate only approved projections and consistency checks from parsed records.
#[derive(Default)]
pub struct Observations {
    facts: Vec<Value>,
    groups: BTreeMap<Scope, Group>,
}

impl Observations {
    pub fn push(&mut self, row: &Value) {
        let fact = project(row);
        if let Some(key) = Scope::new(row) {
            let group = self.groups.entry(key).or_default();
            group.observe(row, fact.is_some());
            if fact.is_some() {
                group.indices.push(self.facts.len());
            }
        }
        if let Some(fact) = fact {
            self.facts.push(fact);
        }
    }

    pub fn facts(&self) -> &[Value] {
        &self.facts
    }

    pub fn into_facts(self) -> Vec<Value> {
        self.facts
    }

    /// Keep the ordinary sample plus the evidence for earlier diagnoses only.
    /// Group indices refer to the unfiltered data, so consume the collector.
    pub fn into_recent_facts(self, first_recent: usize) -> Vec<Value> {
        if first_recent == 0 {
            return self.facts;
        }
        let mut keep = vec![false; first_recent];
        for group in self.groups.values() {
            if group.indices.iter().any(|&i| i < first_recent)
                && group.evaluate(&self.facts).is_some()
            {
                for &index in &group.indices {
                    if let Some(flag) = keep.get_mut(index) {
                        *flag = true;
                    }
                }
            }
        }
        self.facts
            .into_iter()
            .enumerate()
            .filter_map(|(i, fact)| (i >= first_recent || keep[i]).then_some(fact))
            .collect()
    }

    pub fn diagnoses(&self) -> Vec<Value> {
        self.groups
            .iter()
            .filter_map(|(key, group)| {
                let mut item = group.evaluate(&self.facts)?;
                item["instance_id"] = json!(key.instance);
                item["runtime_id"] = json!(key.runtime);
                item["request_id"] = json!(key.request);
                item["agent"] = json!(key.agent);
                item["sandbox_run_id"] = json!(key.run);
                Some(item)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(name: &str) -> Value {
        json!({"event":name,"agent":"alice","request_id":"r","details":{
            "instance_id":"i","runtime_id":"p","client_connection_id":"c",
            "sandbox_run":{"agent":"alice","agent_id":"id-a","run_id":"s"}
        }})
    }

    fn result(rows: &[&Value]) -> String {
        let mut observations = Observations::default();
        for row in rows {
            observations.push(row);
        }
        let items = observations.diagnoses();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["service_recovery"], false);
        items[0]["id"].as_str().unwrap().to_owned()
    }

    #[test]
    fn cancelled_publications_distinguish_observed_broker_boundaries() {
        let mut row = event("coord.publish_progress");
        let d = &mut row["details"];
        d["elapsed_ms"] = json!(50);
        d["cancelled"] = json!(true);
        d["stage"] = json!("authorize");
        assert_eq!(result(&[&row]), "coord.publish_interrupted");
        let d = &mut row["details"];
        d["message_id"] = json!(format!("msg-{}", "a".repeat(32)));
        d["prepared_ms"] = json!(10);
        d["publishing_ms"] = json!(20);
        d["stage"] = json!("submit");
        assert_eq!(result(&[&row]), "coord.publish_unknown");
        row["details"]["stage"] = json!("ack");
        row["details"]["submitted_ms"] = json!(25);
        assert_eq!(result(&[&row]), "coord.publish_unknown");
        let mut flow = event("traffic.flow");
        flow["details"]["prepared_status"] = json!(503);
        assert_eq!(result(&[&flow, &row]), "coord.publish_unknown");
        assert_eq!(result(&[&flow, &row, &flow]), "coord.publish_conflict");
        flow["details"]["upstream_status"] = json!(503);
        assert_eq!(result(&[&row, &flow]), "coord.publish_conflict");
        flow["details"]["upstream_status"] = Value::Null;
        flow["details"]["prepared_status"] = json!(403);
        assert_eq!(result(&[&row, &flow]), "coord.publish_conflict");
        row["details"]["stage"] = json!("projection");
        row["details"]["sequence"] = json!(12);
        assert!(project(&row).is_none());
        row["details"]["acknowledged_ms"] = json!(22);
        assert!(project(&row).is_none());
        row["details"]["acknowledged_ms"] = json!(30);
        assert_eq!(result(&[&row]), "coord.acknowledged");
        assert_eq!(result(&[&row, &row]), "coord.publish_conflict");
        row["details"]["stage"] = json!("complete");
        row["details"]["cancelled"] = json!(false);
        for state in ["pending", "lost"] {
            row["details"]["attention"] = json!(state);
            assert_eq!(result(&[&row]), "coord.attention_incomplete");
        }
        row["details"]["attention"] = json!("ready");
        let mut observations = Observations::default();
        observations.push(&row);
        assert!(observations.diagnoses().is_empty());
        assert_eq!(observations.facts()[0]["peer_visibility"], "unknown");
    }

    #[test]
    fn progress_respects_scoped_decisions_and_terminal_evidence() {
        let mut flow = event("traffic.flow");
        flow["details"]["prepared_status"] = json!(200);
        flow["details"]["upstream_status"] = json!(200);
        let mut progress = event("traffic.response_progress");
        let d = &mut progress["details"];
        d["upstream_status"] = json!(200);
        d["prepared_status"] = json!(200);
        d["phase"] = json!("waiting_for_upstream_data");
        d["upstream_body_bytes"] = json!(0);
        d["downstream_body_bytes"] = json!(0);
        d["upstream_protocol"] = json!("unconfirmed");
        d["downstream_body"] = json!("in_progress");
        assert_eq!(result(&[&progress]), "waiting.body");
        let mut end = progress.clone();
        end["details"]["phase"] = json!("terminal");
        end["details"]["upstream_protocol"] = json!("complete");
        end["details"]["downstream_body"] = json!("complete");
        assert_eq!(result(&[&end, &progress, &flow]), "response.empty");
        let mut denied = event("traffic.request_outcome");
        denied["details"]["status"] = json!(403);
        denied["details"]["decision"] = json!("deny");
        assert_eq!(result(&[&flow, &end, &denied]), "conflict.progress");
        denied["details"]["status"] = json!(200);
        assert_eq!(result(&[&denied, &end]), "conflict.progress");
        denied["details"]["runtime_id"] = json!("other");
        assert_eq!(result(&[&denied, &end]), "response.empty");
        progress["details"]["upstream_body_bytes"] = json!(12);
        assert_eq!(result(&[&progress]), "waiting.stream");
        assert_eq!(result(&[&end, &progress]), "conflict.progress");
        end["details"]["upstream_body_bytes"] = json!(12);
        end["details"]["downstream_body_bytes"] = json!(12);
        let mut observed = Observations::default();
        for row in [&end, &flow, &progress] {
            observed.push(row);
        }
        assert!(observed.diagnoses().is_empty());
        assert_eq!(observed.facts()[0]["application_completion"], "unknown");
        end["details"]["downstream_body"] = json!("released_before_eof");
        assert_eq!(result(&[&end, &flow]), "response.downstream_released");
        end["details"]["downstream_body"] = json!("body_error");
        assert_eq!(result(&[&end]), "response.body_error");
        end["details"]["upstream_protocol"] = json!("aborted");
        assert_eq!(result(&[&end, &flow]), "response.aborted");
    }

    #[test]
    fn response_hook_precedes_scanner_and_parent_failure_wraps_a_407() {
        let mut flow = event("traffic.flow");
        flow["details"]["prepared_status"] = json!(502);
        flow["details"]["upstream_status"] = Value::Null;
        flow["details"]["first_failure"] =
            json!({"stage":"parent_connect","category":"http_refusal","hop_status":407});
        let mut outcome = event("traffic.request_outcome");
        outcome["details"]["status"] = json!(502);
        outcome["details"]["decision"] = json!("error");
        assert_eq!(result(&[&flow, &outcome]), "parent.407");
        flow["details"]["route"] = json!("direct");
        assert_eq!(result(&[&flow, &outcome]), "conflict.access");
        flow["details"]["route"] = json!("parent");
        flow["details"]["first_failure"]["hop_status"] = json!(503);
        assert_eq!(result(&[&flow, &outcome]), "parent.http_refusal");
        flow["details"]["route"] = json!("direct");
        assert_eq!(result(&[&flow, &outcome]), "conflict.server");
        flow["details"]["upstream_status"] = json!(200);
        flow["details"]["first_failure"] = Value::Null;
        let mut response = event("traffic.response");
        response["details"]["status"] = json!(200);
        let mut scanner = event("security.pattern_scanner");
        scanner["decision"] = json!("deny");
        scanner["details"]["direction"] = json!("response");
        scanner["details"]["outcome"] = json!("match_blocked");
        assert_eq!(
            result(&[&response, &scanner, &flow, &outcome]),
            "conflict.access"
        );
        outcome["details"]["decision"] = json!("deny");
        assert_eq!(
            result(&[&response, &scanner, &flow, &outcome]),
            "scanner.response"
        );
        response["details"]["status"] = json!(401);
        assert_eq!(
            result(&[&response, &scanner, &flow, &outcome]),
            "conflict.access"
        );
    }

    #[test]
    fn parent_refusal_during_confirmation_preserves_the_uncertain_write() {
        let mut flow = event("traffic.flow");
        flow["details"]["prepared_status"] = json!(503);
        flow["details"]["upstream_status"] = json!(201);
        flow["details"]["route"] = json!("parent");
        flow["details"]["first_failure"] =
            json!({"stage":"parent_connect","category":"http_refusal","hop_status":407});
        let mut outcome = event("traffic.request_outcome");
        outcome["details"]["status"] = json!(503);
        outcome["details"]["decision"] = json!("unknown");
        outcome["details"]["gateway_code"] = json!("GATEWAY_DOCKER_OUTCOME_UNKNOWN");
        assert_eq!(result(&[&flow, &outcome]), "gateway.docker_outcome_unknown");
        flow["details"]["route"] = json!("direct");
        assert_eq!(result(&[&flow, &outcome]), "conflict.server");
    }

    #[test]
    fn local_probe_and_pre_policy_denials_still_require_a_guard_decision() {
        let mut flow = event("traffic.flow");
        flow["details"]["prepared_status"] = json!(403);
        flow["details"]["upstream_status"] = Value::Null;
        let mut outcome = event("traffic.request_outcome");
        outcome["details"]["status"] = json!(403);
        outcome["details"]["decision"] = json!("deny");
        outcome["details"]["coverage"] = json!("local_endpoint");
        let mut guard = event("security.network_guard");
        guard["decision"] = json!("deny");
        let mut evaluation = event("security.network_guard.evaluated");
        evaluation["details"]["outcome"] = json!("blocked");
        evaluation["details"]["trace"] = json!({"status":403,"outcome":"blocked"});
        for pdp in [Value::Null, json!({"effect":"error"})] {
            evaluation["details"]["pdp"] = pdp;
            assert_eq!(result(&[&evaluation, &outcome, &flow]), "unresolved.access");
            assert_eq!(
                result(&[&guard, &evaluation, &outcome, &flow]),
                "network.denied"
            );
        }
        evaluation["details"]["pdp"] = json!({"effect":"allow"});
        assert_eq!(
            result(&[&guard, &evaluation, &outcome, &flow]),
            "conflict.access"
        );
    }

    #[test]
    fn clipped_and_conflicting_records_have_distinct_results() {
        let mut flow = event("traffic.flow");
        flow["details"]["prepared_status"] = json!(429);
        flow["details"]["upstream_status"] = Value::Null;
        let mut denied = event("traffic.request_outcome");
        denied["decision"] = json!("deny");
        denied["details"]["status"] = json!(429);
        let mut guard = event("security.network_guard");
        guard["decision"] = json!("budget_exceeded");
        guard["details"]["decision_type"] = json!("rate_limited");
        guard["details"]["method"] = json!("GET");
        guard["details"]["budget"] = json!({"kind":"network_request","scope":"global"});
        assert_eq!(result(&[&flow, &denied]), "unresolved.429");
        assert_eq!(result(&[&guard, &flow, &denied]), "network.budget");
        let mut other = guard.clone();
        other["details"]["runtime_id"] = json!("q");
        assert_eq!(result(&[&other, &flow]), "unresolved.429");
        for (field, value) in [
            ("/details/sandbox_run/agent_id", "id-b"),
            ("/details/method", "CONNECT"),
            ("/details/budget/kind", "network_connect"),
            ("/details/client_connection_id", "different"),
        ] {
            let mut mismatch = guard.clone();
            *mismatch.pointer_mut(field).unwrap() = json!(value);
            assert_eq!(result(&[&mismatch, &flow]), "conflict.429");
            assert_eq!(result(&[&flow, &mismatch]), "conflict.429");
        }
        flow["details"]["upstream_status"] = json!(429);
        assert_eq!(result(&[&flow, &denied]), "conflict.429");
        guard["decision"] = json!("warn");
        assert_eq!(result(&[&guard, &flow]), "upstream.429");
    }
}
