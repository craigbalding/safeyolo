use super::*;
use serde_json::json;

pub(super) fn evaluation(source: &str) -> Result<Evaluation> {
    let document: Value = serde_json::from_str(source).unwrap();
    let mut policy = Evaluation::new(
        document
            .pointer("/budgets/network:request")
            .and_then(Value::as_u64),
    );
    for permission in document["permissions"].as_array().into_iter().flatten() {
        policy.push_permission(permission, false, false, false, None)?;
    }
    policy.sort();
    Ok(policy)
}

fn rules(permissions: Value, global: Option<u64>) -> Evaluation {
    evaluation(&json!({"permissions":permissions,"budgets":{"network:request":global}}).to_string())
        .unwrap()
}

fn request(host: &str) -> NetworkRequest<'_> {
    NetworkRequest {
        agent: None,
        host,
        port: Some(443),
        method: "GET",
        path: "/",
    }
}

fn budget() -> Evaluation {
    rules(
        json!([{"action":"network:request","resource":"*","effect":"budget","budget":10}]),
        Some(100),
    )
}

#[test]
fn network_rule_precedence_preserves_agents_ports_simple_denials_and_task_overrides() {
    let mut baseline = rules(
        json!([
            {"action":"network:request","resource":"*","effect":"prompt"},
            {"action":"network:request","resource":"api.invalid/*","effect":"allow","condition":{"agent":"alice"}},
            {"action":"network:request","resource":"api.invalid/*","effect":"prompt","condition":{"port":22}}
        ]),
        None,
    );
    baseline
        .push_permission(
            &json!({"action":"network:request","resource":"api.invalid/*","effect":"deny"}),
            false,
            true,
            false,
            None,
        )
        .unwrap();
    baseline.sort();
    let task = rules(
        json!([{"action":"network:request","resource":"api.invalid/*","effect":"allow","condition":{"port":22}}]),
        None,
    );
    for (agent, port, task, expected) in [
        (None, 443, None, Effect::Deny),
        (Some("alice"), 443, None, Effect::Allow),
        (None, 22, None, Effect::Prompt),
        (None, 22, Some(&task), Effect::Allow),
    ] {
        let actual = baseline
            .evaluate_with(
                NetworkRequest {
                    agent,
                    port: Some(port),
                    ..request("api.invalid")
                },
                1_000_000.,
                false,
                task,
                None,
                |_| false,
            )
            .unwrap();
        assert_eq!(actual.effect, expected);
    }
}

#[test]
fn method_and_path_conditions_keep_unicode_case_and_literal_prefix() {
    let policy = rules(
        json!([{"action":"network:request","resource":"*","effect":"allow","condition":{"method":"straße","path_prefix":"/Private"}}]),
        None,
    );
    for (method, path, expected) in [
        ("STRASSE", "/Private/file", Effect::Allow),
        ("straße", "/private/file", Effect::Deny),
        ("GET", "/Private", Effect::Deny),
    ] {
        assert_eq!(
            policy
                .evaluate(
                    NetworkRequest {
                        method,
                        path,
                        ..request("api.invalid")
                    },
                    0.,
                    false
                )
                .unwrap()
                .effect,
            expected
        );
    }
}

#[test]
fn inferred_rules_never_become_authority() {
    let policy = rules(
        json!([{"action":"network:request","resource":"*","effect":"allow","tier":"inferred"}]),
        None,
    );
    assert_eq!(
        policy
            .evaluate(request("api.invalid"), 0., true)
            .unwrap()
            .effect,
        Effect::Deny
    );
    assert_eq!(policy.tracker_stats().unwrap()["tracked_keys"], 0);
}

#[test]
fn previews_connect_and_global_limits_keep_separate_atomic_counters() {
    let policy = budget();
    for _ in 0..3 {
        assert_eq!(
            policy
                .evaluate(request("api.invalid"), 0., false)
                .unwrap()
                .effect,
            Effect::Allow
        );
    }
    assert_eq!(policy.tracker_stats().unwrap()["tracked_keys"], 0);
    for method in ["GET", "CONNECT"] {
        let request = NetworkRequest {
            method,
            ..request("api.invalid")
        };
        assert_eq!(
            policy.evaluate(request, 0., true).unwrap().effect,
            Effect::Allow
        );
        assert_eq!(
            policy.evaluate(request, 0., true).unwrap().effect,
            Effect::Allow
        );
        let before = policy.budgets.lock().unwrap().clone();
        assert_eq!(
            policy.evaluate(request, 0., true).unwrap().effect,
            Effect::BudgetExceeded
        );
        assert_eq!(*policy.budgets.lock().unwrap(), before);
    }
    assert_eq!(policy.tracker_stats().unwrap()["tracked_keys"], 4);
}

#[test]
fn task_budget_uses_the_lower_ceiling_and_reset_preserves_global_keys() {
    let baseline = rules(
        json!([{"action":"network:request","resource":"*","effect":"allow"}]),
        Some(100),
    );
    let task = rules(json!([]), Some(10));
    assert_eq!(baseline.effective_network_budget(Some(&task)), Some(10));
    for _ in 0..2 {
        assert_eq!(
            baseline
                .evaluate_with(request("api.invalid"), 0., true, Some(&task), None, |_| {
                    false
                })
                .unwrap()
                .effect,
            Effect::Allow
        );
    }
    baseline
        .reset_budgets(Some(&json!("network:request:api.invalid")))
        .unwrap();
    assert_eq!(
        baseline
            .evaluate_with(request("api.invalid"), 0., true, Some(&task), None, |_| {
                false
            })
            .unwrap()
            .effect,
        Effect::BudgetExceeded
    );
    assert_eq!(
        baseline.tracker_stats().unwrap()["keys"],
        json!(["network:request:__global__"])
    );
}

#[test]
fn reload_and_clones_retain_the_private_state_and_reset_does_not_reset_evaluations() {
    let original = budget();
    original.evaluate(request("api.invalid"), 0., true).unwrap();
    let clone = original.clone();
    let mut reloaded = budget();
    reloaded.retain_state(&original);
    for current in [&clone, &reloaded] {
        assert!(Arc::ptr_eq(&current.budgets, &original.budgets));
        assert!(Arc::ptr_eq(&current.evaluations, &original.evaluations));
    }
    clone.reset_budgets(None).unwrap();
    assert_eq!(reloaded.tracker_stats().unwrap()["tracked_keys"], 0);
    assert_eq!(reloaded.evaluations(), 1);
}

#[test]
fn port_and_clock_errors_keep_evaluation_order_and_do_not_spend_budgets() {
    let policy = budget();
    assert!(
        policy
            .evaluate(
                NetworkRequest {
                    port: Some(0),
                    ..request("api.invalid")
                },
                0.,
                true
            )
            .is_err()
    );
    assert_eq!(policy.evaluations(), 0);
    for now in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert_eq!(
            policy
                .evaluate(request("api.invalid"), now, true)
                .unwrap_err()
                .message,
            "budget timestamp must be finite"
        );
    }
    assert_eq!(policy.evaluations(), 3);
    assert_eq!(policy.tracker_stats().unwrap()["tracked_keys"], 0);
}

#[test]
fn unavailable_feeds_deny_before_matching_or_delegation() {
    let policy = budget();
    let result = policy
        .evaluate_with(
            request("api.invalid"),
            0.,
            true,
            None,
            Some("blocked-feed"),
            |_| panic!("a feed denial cannot delegate"),
        )
        .unwrap();
    assert_eq!(result.effect, Effect::Deny);
    assert_eq!(result.matched_resource.as_deref(), Some("$blocked-feed"));
    assert_eq!(policy.evaluations(), 1);
    assert_eq!(policy.tracker_stats().unwrap()["tracked_keys"], 0);
}

#[test]
fn delegation_only_changes_prompt_and_still_charges_the_global_budget() {
    for effect in ["allow", "deny", "prompt"] {
        let policy = rules(
            json!([{"action":"network:request","resource":"*","effect":effect}]),
            Some(10),
        );
        let called = std::cell::Cell::new(false);
        let result = policy
            .evaluate_with(request("api.invalid"), 0., true, None, None, |_| {
                called.set(true);
                true
            })
            .unwrap();
        assert_eq!(called.get(), effect == "prompt");
        assert_eq!(
            result.effect,
            if effect == "deny" {
                Effect::Deny
            } else {
                Effect::Allow
            }
        );
        assert_eq!(
            policy.tracker_stats().unwrap()["tracked_keys"],
            if effect == "deny" { 0 } else { 1 }
        );
    }
}

#[test]
fn recognized_credentials_skip_only_the_unknown_default() {
    let mut policy = Evaluation::new(None);
    policy
        .push_permission(
            &json!({"action":"credential:use","resource":"*","effect":"prompt"}),
            false,
            false,
            true,
            None,
        )
        .unwrap();
    let request = CredentialRequest {
        credential_type: "fixture",
        destination: "api.invalid",
        path: "/",
        credential_hmac: Some("one"),
    };
    assert_eq!(
        policy.evaluate_credential(request, 0.).unwrap().effect,
        Effect::Prompt
    );
    assert_eq!(
        policy
            .evaluate_credential_with(request, 0., None, true, None, || false)
            .unwrap()
            .effect,
        Effect::Allow
    );
    policy.push_permission(&json!({"action":"credential:use","resource":"api.invalid/*","effect":"deny","condition":{"credential":"hmac:one"}}), false, false, false, None).unwrap();
    policy.sort();
    assert_eq!(
        policy
            .evaluate_credential_with(request, 0., None, true, None, || panic!(
                "a denial cannot delegate"
            ))
            .unwrap()
            .effect,
        Effect::Deny
    );
}

#[test]
fn credential_limits_share_hmacs_and_stay_separate_from_network_and_global_limits() {
    let policy = rules(
        json!([
            {"action":"credential:use","resource":"*","effect":"budget","budget":10},
            {"action":"network:request","resource":"*","effect":"allow"}
        ]),
        Some(10),
    );
    for (hmac, expected) in [
        ("one", Effect::Allow),
        ("two", Effect::Allow),
        ("three", Effect::BudgetExceeded),
    ] {
        let request = CredentialRequest {
            credential_type: "fixture",
            destination: "api.invalid",
            path: "/",
            credential_hmac: Some(hmac),
        };
        assert_eq!(
            policy.evaluate_credential(request, 0.).unwrap().effect,
            expected
        );
    }
    assert_eq!(
        policy.tracker_stats().unwrap()["keys"],
        json!(["credential:use:api.invalid:fixture"])
    );
    assert_eq!(
        policy
            .evaluate(request("api.invalid"), 0., true)
            .unwrap()
            .effect,
        Effect::Allow
    );
}

#[test]
fn gateway_routes_keep_literal_paths_missing_condition_context_and_raw_budgets() {
    let policy = rules(
        json!([
            {"action":"gateway:request","resource":"svc:/a/../b","effect":"allow","condition":{"method":"GET"}},
            {"action":"gateway:request","resource":"svc:/budget","effect":"budget","budget":10},
            {"action":"gateway:request","resource":"svc:/hidden","effect":"allow","condition":{"path_prefix":"/hidden"}}
        ]),
        None,
    );
    for (path, expected) in [
        ("/a/../b", Effect::Allow),
        ("/budget", Effect::Budget),
        ("/hidden", Effect::Deny),
    ] {
        assert_eq!(
            policy
                .evaluate_gateway_request(
                    GatewayRequest {
                        service: "svc",
                        capability: "read",
                        agent: "alice",
                        method: "GET",
                        path
                    },
                    None,
                    0.
                )
                .effect,
            expected
        );
    }
    assert_eq!(policy.tracker_stats().unwrap()["tracked_keys"], 0);
}

#[test]
fn generated_route_replacement_keeps_authored_rules() {
    let mut policy = rules(
        json!([{"action":"gateway:request","resource":"svc:/authored","effect":"deny"}]),
        None,
    );
    policy
        .push_permission(
            &json!({"action":"gateway:request","resource":"svc:/generated","effect":"allow"}),
            true,
            false,
            false,
            None,
        )
        .unwrap();
    policy.remove_generated_routes();
    assert_eq!(policy.permission_count(), 1);
    let request = GatewayRequest {
        service: "svc",
        capability: "read",
        agent: "alice",
        method: "GET",
        path: "/authored",
    };
    assert_eq!(
        policy
            .evaluate_gateway_request(request, None, 0.)
            .matched_resource
            .as_deref(),
        Some("svc:/authored")
    );
    assert_eq!(
        policy
            .evaluate_gateway_request(
                GatewayRequest {
                    path: "/generated",
                    ..request
                },
                None,
                0.
            )
            .matched_resource,
        None
    );
}

#[test]
fn required_addons_resist_task_domain_and_client_bypasses() {
    for required in [json!([]), json!(["network_guard"])] {
        let mut policy = Evaluation::new(None);
        policy.configure(json!({"required":required,"domains":{"*.invalid":{"bypass":["network_guard"]}},"clients":{"alice":{"addons":{"network_guard":{"enabled":false}}}}}).as_object().unwrap()).unwrap();
        let mut task = Evaluation::new(None);
        task.configure(
            json!({"required":[],"addons":{"network_guard":{"enabled":false}}})
                .as_object()
                .unwrap(),
        )
        .unwrap();
        let expected = required.as_array().unwrap().len() == 1;
        for (domain, client) in [
            (Some("api.invalid"), None),
            (None, Some("alice")),
            (None, None),
        ] {
            assert_eq!(
                policy.is_addon_enabled(Addon::NetworkGuard, domain, client, Some(&task), 0.),
                expected
            );
        }
    }
}

#[test]
fn concurrent_clones_charge_once_under_the_same_lock() {
    let policy = budget();
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let policy = policy.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                policy
                    .evaluate(request("api.invalid"), 0., true)
                    .unwrap()
                    .effect
            })
        })
        .collect();
    let allowed = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .filter(|effect| *effect == Effect::Allow)
        .count();
    assert_eq!(allowed, 2);
    assert_eq!(policy.evaluations(), 8);
    assert_eq!(policy.tracker_stats().unwrap()["tracked_keys"], 2);
}

#[test]
fn poisoned_tracker_is_an_explicit_reporting_error() {
    let policy = Evaluation::new(None);
    let copy = policy.clone();
    let result = std::panic::catch_unwind(move || {
        let _locked = copy.budgets.lock().unwrap();
        panic!("synthetic tracker owner failure");
    });
    assert!(result.is_err());
    assert_eq!(policy.tracker_stats(), Err(BudgetStatsError::Poisoned));
}

impl Evaluation {
    /// `now_ms` is epoch milliseconds. A lookup with consume=false counts one
    /// evaluation while leaving the budget counters unchanged.
    pub(super) fn evaluate(
        &self,
        request: NetworkRequest<'_>,
        now_ms: f64,
        consume: bool,
    ) -> Result<Decision> {
        self.evaluate_with(request, now_ms, consume, None, None, |_| false)
    }
    /// Credential checks intentionally receive neither agent nor request method.
    /// Different HMACs of one type share a destination/type counter; network and
    /// configured aggregate credential budgets do not participate in this path.
    pub(super) fn evaluate_credential(
        &self,
        request: CredentialRequest<'_>,
        now_ms: f64,
    ) -> Result<Decision> {
        self.evaluate_credential_with(request, now_ms, None, false, None, || false)
    }
}

#[test]
fn per_agent_credential_allow_isolates_peers_while_global_rules_remain_compatible() {
    let policy = rules(
        json!([
            {"action":"credential:use","resource":"*","effect":"prompt"},
            {"action":"credential:use","resource":"scoped.example.com/*","effect":"allow",
                "condition":{"agent":"alice","credential":["hmac:scoped-fp"]}},
            {"action":"credential:use","resource":"shared.example.com/*","effect":"allow",
                "condition":{"credential":["hmac:shared-fp"]}}
        ]),
        None,
    );

    let scoped_req = CredentialRequest {
        credential_type: "synthetic",
        destination: "scoped.example.com",
        path: "/v1/data",
        credential_hmac: Some("scoped-fp"),
    };
    assert_eq!(
        policy
            .evaluate_credential_with(scoped_req, 0.0, None, false, Some("alice"), || false)
            .unwrap()
            .effect,
        Effect::Allow
    );
    assert_eq!(
        policy
            .evaluate_credential_with(scoped_req, 0.0, None, false, Some("bob"), || false)
            .unwrap()
            .effect,
        Effect::Prompt
    );
    assert_eq!(
        policy
            .evaluate_credential_with(scoped_req, 0.0, None, false, None, || false)
            .unwrap()
            .effect,
        Effect::Prompt
    );

    let shared_req = CredentialRequest {
        credential_type: "synthetic",
        destination: "shared.example.com",
        path: "/v1/data",
        credential_hmac: Some("shared-fp"),
    };
    for agent in [Some("alice"), Some("bob"), None] {
        assert_eq!(
            policy
                .evaluate_credential_with(shared_req, 0.0, None, false, agent, || false)
                .unwrap()
                .effect,
            Effect::Allow,
            "global credential:use rule must remain backward-compatible for {agent:?}"
        );
    }
}

#[test]
fn exhausted_limit_identifies_the_first_refusal_without_exposing_a_key() {
    for (condition, scope) in [
        (json!({}), BudgetScope::Destination),
        (json!({"port":443}), BudgetScope::DestinationPort),
    ] {
        let policy = rules(
            json!([{"action":"network:request","resource":"*","effect":"budget",
                    "budget":1,"condition":condition}]),
            Some(1),
        );
        let first = request("first.invalid");
        for _ in 0..2 {
            assert!(
                policy
                    .evaluate(first, 0., true)
                    .unwrap()
                    .exhausted_budget
                    .is_none()
            );
        }
        let before = policy.budgets.lock().unwrap().clone();
        for (host, expected) in [
            ("first.invalid", scope),
            ("other.invalid", BudgetScope::Global),
        ] {
            let rejected = policy.evaluate(request(host), 0., true).unwrap();
            assert_eq!(rejected.effect, Effect::BudgetExceeded);
            assert_eq!(
                rejected.exhausted_budget,
                Some(ExhaustedBudget {
                    kind: BudgetKind::NetworkRequest,
                    scope: expected,
                })
            );
            assert!(
                !serde_json::to_string(&rejected.exhausted_budget)
                    .unwrap()
                    .contains(host)
            );
        }
        assert_eq!(*policy.budgets.lock().unwrap(), before);
    }
}

#[test]
fn host_rule_expiry_filters_simple_wildcard_and_agent_rules_before_precedence() {
    let boundary = 1000.;
    for (effect, fallback) in [("allow", "deny"), ("deny", "allow")] {
        for (resource, agent, simple) in [
            ("api.invalid/*", None, true),
            ("*.invalid/*", None, false),
            ("api.invalid/*", Some("alice"), false),
            ("*.invalid/*", Some("alice"), false),
        ] {
            let fallback_resource = if agent.is_some() {
                "api.invalid/*"
            } else {
                "*"
            };
            let mut policy = rules(
                json!([{"action":"network:request", "resource":fallback_resource, "effect":fallback}]),
                None,
            );
            let permission = json!({"action":"network:request", "resource":resource, "effect":effect,
                "condition":agent.map(|agent| json!({"agent":agent}))});
            policy
                .push_permission(&permission, false, simple, false, Some(boundary))
                .unwrap();
            policy.sort();
            for now in [boundary - 1., boundary, boundary + 1.] {
                let decision = policy
                    .evaluate(
                        NetworkRequest {
                            agent: Some("alice"),
                            ..request("api.invalid")
                        },
                        now,
                        false,
                    )
                    .unwrap();
                let expected = if now < boundary { effect } else { fallback };
                assert_eq!(
                    decision.effect,
                    if expected == "allow" {
                        Effect::Allow
                    } else {
                        Effect::Deny
                    },
                    "{permission} at {now}"
                );
                assert_eq!(
                    decision.matched_resource.as_deref(),
                    Some(if now < boundary {
                        resource
                    } else {
                        fallback_resource
                    })
                );
            }
        }
    }
}

#[test]
fn host_rule_expiry_does_not_hide_the_baseline_or_change_delegation() {
    let mut baseline = rules(
        json!([{"action":"network:request","resource":"api.invalid/*","effect":"allow","condition":{"method":"GET"}}]),
        None,
    );
    let mut task = Evaluation::new(None);
    task.push_permission(&json!({"action":"network:request","resource":"api.invalid/*","effect":"deny","condition":{"method":"GET"}}), false, false, false, Some(1000.)).unwrap();
    for (now, expected) in [
        (999., Effect::Deny),
        (1000., Effect::Allow),
        (1001., Effect::Allow),
    ] {
        assert_eq!(
            baseline
                .evaluate_with(
                    request("api.invalid"),
                    now,
                    false,
                    Some(&task),
                    None,
                    |_| panic!("a non-prompt rule cannot delegate")
                )
                .unwrap()
                .effect,
            expected
        );
    }
    baseline = rules(
        json!([{"action":"network:request","resource":"*","effect":"prompt"}]),
        None,
    );
    baseline
        .push_permission(
            &json!({"action":"network:request","resource":"api.invalid/*","effect":"deny"}),
            false,
            true,
            false,
            Some(1000.),
        )
        .unwrap();
    assert_eq!(
        baseline
            .evaluate_with(request("api.invalid"), 999., false, None, None, |_| panic!(
                "an active denial cannot delegate"
            ))
            .unwrap()
            .effect,
        Effect::Deny
    );
    for granted in [false, true] {
        let called = std::cell::Cell::new(false);
        assert_eq!(
            baseline
                .evaluate_with(request("api.invalid"), 1000., false, None, None, |_| {
                    called.set(true);
                    granted
                })
                .unwrap()
                .effect,
            if granted {
                Effect::Allow
            } else {
                Effect::Prompt
            }
        );
        assert!(called.get());
    }
}
