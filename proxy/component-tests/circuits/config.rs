use super::*;
use crate::policy::{Format, NetworkRequest, Policy, TimestampPaths};
use serde_json::{Value, json};

fn described_value(value: &Value, types: &TimestampPaths, path: &[&str]) -> Value {
    if let Some(value) = types.value_at(path) {
        return json!({"temporal": value.python_display()});
    }
    match value {
        Value::Object(values) => json!({"mapping": values.iter().map(|(key, value)| {
                let mut child = path.to_vec();
                child.push(key);
                let key = types.key_at(&child).map_or_else(|| json!(key), |value| json!({"temporal":value.python_display()}));
                json!({"key":key,"value":described_value(value,types,&child)})
            }).collect::<Vec<_>>()}),
        Value::Array(values) => Value::Array(
            values
                .iter()
                .enumerate()
                .map(|(index, value)| {
                    let index = index.to_string();
                    let mut child = path.to_vec();
                    child.push(&index);
                    described_value(value, types, &child)
                })
                .collect(),
        ),
        _ => value.clone(),
    }
}

fn described(value: &CircuitValue) -> Value {
    if let Some((value, types)) = value.annotated() {
        described_value(value, types, &[])
    } else {
        described_value(&value.json().unwrap(), &TimestampPaths::default(), &[])
    }
}

fn settings(settings: &Settings) -> Value {
    json!({
        "failure_threshold":described(&settings.failure_threshold),
        "success_threshold":described(&settings.success_threshold),
        "timeout_seconds":described(&settings.timeout_seconds),
        "half_open_max_requests":described(&settings.half_open_max_requests),
        "use_exponential_backoff":settings.use_exponential_backoff,
        "max_timeout_seconds":described(&settings.max_timeout_seconds),
        "backoff_multiplier":described(&settings.backoff_multiplier),
        "jitter_factor":described(&settings.jitter_factor),
        "streak_decay_seconds":described(&settings.streak_decay_seconds),
    })
}

fn error_name(kind: ErrorKind) -> &'static str {
    match kind {
        ErrorKind::Type => "TypeError",
        ErrorKind::Value => "ValueError",
        ErrorKind::Overflow => "OverflowError",
        ErrorKind::ZeroDivision => "ZeroDivisionError",
        ErrorKind::Compatibility => "Compatibility",
        ErrorKind::Invalid => "Invalid",
        ErrorKind::Audit(_) => "Audit",
    }
}

#[test]
fn source_config_application_trace_and_reached_operations() {
    let fixture = crate::policy::parse_json(
        include_str!("../../tests/circuit_config_source.json"),
        false,
    )
    .unwrap();
    let mut observed_steps = 0;
    for row in fixture["rows"].as_array().unwrap() {
        let cb = CircuitBreaker::new();
        for step in row["steps"].as_array().unwrap() {
            observed_steps += 1;
            let input = &step["input"];
            let result = if let Some(raw) = input.get("raw") {
                cb.apply_sensor_config(raw)
            } else {
                let format = match input["format"].as_str().unwrap() {
                    "json" => Format::Json,
                    "toml" => Format::Toml,
                    "yaml" => Format::Yaml,
                    _ => unreachable!(),
                };
                let policy = input["source"]
                    .as_str()
                    .map_or_else(Policy::unconfigured, |source| {
                        Policy::parse_at(source, format, 0.).unwrap()
                    });
                let before = (
                    policy.engine_stats().unwrap(),
                    policy.budget_stats(100_000.).unwrap(),
                    policy.policy_hash(),
                );
                let result = cb.apply_policy_config(&policy);
                assert_eq!(
                    before,
                    (
                        policy.engine_stats().unwrap(),
                        policy.budget_stats(100_000.).unwrap(),
                        policy.policy_hash()
                    )
                );
                result
            };
            let name = format!("{} step {}", row["case"], step["index"]);
            if input["structural_gap"] == true {
                assert_eq!(result.unwrap_err().kind(), ErrorKind::Invalid, "{name}");
                assert_eq!(
                    step["error"], "AttributeError",
                    "source raw-cache structural failure differs categorically"
                );
            } else if step["error"].is_null() {
                assert_eq!(
                    result.unwrap(),
                    step["changed"].as_bool().unwrap(),
                    "{name}"
                );
            } else {
                assert_eq!(
                    error_name(result.unwrap_err().kind()),
                    step["error"].as_str().unwrap(),
                    "{name}"
                );
            }
            if let Some(operation) = input["operation"].as_str() {
                let result = if operation == "failure" {
                    cb.record_failure("owned.invalid", None, 100., &mut || 0.5)
                        .map(|_| Value::Null)
                } else {
                    cb.settings()
                        .unwrap()
                        .calculate_timeout(if operation == "timeout0" { 0 } else { 1 }, &mut || 0.5)
                        .map(|value| described(&value))
                };
                let actual = match result {
                    Ok(value) => json!({"value":value,"error":null}),
                    Err(error) => json!({"value":null,"error":error_name(error.kind())}),
                };
                assert_eq!(actual, step["operation"], "{name} operation");
            }
            let rendered = cb
                .stats_document(true, 100., &mut || 0.5)
                .and_then(|value| value.value.render_json(false).map_err(Into::into));
            assert_eq!(
                rendered.err().map(|error| error_name(error.kind())),
                step["stats_json_error"].as_str(),
                "{name} stats JSON"
            );
            assert!(
                !cb.apply_sensor_config(&json!({"policy_hash":step["last_hash"]}))
                    .unwrap(),
                "{name} hash"
            );
            let current = cb.settings().unwrap();
            assert_eq!(settings(&current), step["settings"], "{name} settings");
            assert_eq!(
                json!(current.excluded_domains),
                step["excluded_strings"],
                "{name} exclusions"
            );
        }
    }
    assert_eq!(fixture["rows"].as_array().unwrap().len(), 21);
    assert_eq!(observed_steps, 44);
    assert_eq!(fixture["network_attempts"], 0);
}

#[test]
fn partial_exclusion_error_keeps_all_assignments_and_does_not_commit_hash() {
    let cb = CircuitBreaker::new();
    let source = "addons: {circuit_breaker: {failure_threshold: 1, use_exponential_backoff: false, jitter_factor: 0, excluded_domains: ['first.invalid', {}, 'never.invalid']}}";
    let policy = Policy::parse_at(source, Format::Yaml, 0.).unwrap();
    assert_eq!(
        cb.apply_policy_config(&policy).unwrap_err().kind(),
        ErrorKind::Type
    );
    {
        assert!(!cb.apply_sensor_config(&json!({"policy_hash":""})).unwrap());
        let current = cb.settings().unwrap();
        assert_eq!(current.failure_threshold, 1);
        assert!(!current.use_exponential_backoff);
        assert_eq!(current.jitter_factor, 0);
        assert!(current.excluded_domains.contains("first.invalid"));
        assert!(!current.excluded_domains.contains("never.invalid"));
    }
    assert_eq!(
        cb.apply_policy_config(&policy).unwrap_err().kind(),
        ErrorKind::Type,
        "failed hash must be retried"
    );
    assert_eq!(
        cb.record_failure("owned.invalid", None, 100., &mut || 0.5)
            .unwrap()
            .value
            .state,
        super::State::Open,
        "partially assigned threshold affects the next reached operation"
    );
}

#[test]
fn locked_refresh_and_operation_use_same_state_without_policy_observations() {
    let policy=Policy::parse_at(r#"{"permissions":[{"action":"network:request","resource":"owned.invalid/*","effect":"budget","budget":1}],"addons":{"circuit_breaker":{"failure_threshold":1,"jitter_factor":0}}}"#,Format::Json,0.).unwrap();
    policy
        .evaluate(
            NetworkRequest {
                agent: None,
                host: "owned.invalid",
                port: None,
                method: "GET",
                path: "/",
            },
            100_000.,
            true,
        )
        .unwrap();
    let before = (
        policy.engine_stats().unwrap(),
        policy.budget_stats(100_000.).unwrap(),
        policy.policy_hash(),
    );
    let cb = CircuitBreaker::new();
    let clone = cb.clone();
    let directory = tempfile::tempdir().unwrap();
    let writer = crate::audit::Writer::new(
        directory.path().join("audit.jsonl"),
        crate::audit::Settings::default(),
    );
    let outcome = cb
        .response_current_with_audit(
            &policy,
            "owned.invalid",
            super::ResponseInput {
                enabled: true,
                prior_block: false,
                status: Some(503),
            },
            100.,
            &mut || 0.5,
            &super::Audit::new(&writer, None, None),
        )
        .unwrap();
    assert_eq!(outcome.value, super::ResponseDecision::FailureRecorded);
    assert_eq!(outcome.events.len(), 1);
    assert!(!cb.apply_policy_config(&policy).unwrap());
    assert!(writer.shutdown(std::time::Duration::from_secs(2)).unwrap());
    assert_eq!(clone.settings().unwrap().failure_threshold, 1);
    assert_eq!(
        clone
            .status("owned.invalid", 100., &mut || 0.5)
            .unwrap()
            .value
            .state,
        super::State::Open
    );
    assert_eq!(
        before,
        (
            policy.engine_stats().unwrap(),
            policy.budget_stats(100_000.).unwrap(),
            policy.policy_hash()
        )
    );
}

#[test]
#[ignore = "requires repository Python dependencies; executes actual production config methods"]
fn live_source_config_application_oracle() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap();
    let python = std::env::var_os("SAFEYOLO_PYTHON")
        .unwrap_or_else(|| root.join(".venv/bin/python").into_os_string());
    let output = std::process::Command::new(python)
        .arg(root.join("proxy/tests/circuit_config_source.py"))
        .arg("--check")
        .env(
            "PYTHONPATH",
            format!(
                "{0}/cli/src:{0}",
                std::env::var("SAFEYOLO_SOURCE_ROOT").expect("set SAFEYOLO_SOURCE_ROOT")
            ),
        )
        .current_dir(root)
        .output()
        .expect("run actual Python config oracle");
    assert!(
        output.status.success(),
        "source config oracle failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("\"steps\": 44")
    );
}
