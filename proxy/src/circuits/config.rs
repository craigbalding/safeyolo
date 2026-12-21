//! Apply the source circuit addon's direct settings to the existing state owner.
//! Omitted fields retain values; a failed exclusion update retains prior writes.

use super::{
    CircuitBreaker, CircuitValue, ErrorKind, Inner, Result, Settings, failure_kind, invalid,
};
use crate::policy::{CircuitPolicy, CircuitSettings};
use safeyolo_python_json::temporal::TimestampPaths;
use serde_json::{Map, Value};

impl CircuitBreaker {
    /// Refresh from the canonical policy without serializing its arbitrary values.
    /// This focused facade takes the circuit lock once. A caller that also performs
    /// a circuit operation must use `config::apply` under that same existing lock.
    pub fn apply_policy_config(&self, policy: &dyn CircuitPolicy) -> Result<bool> {
        let view = policy.circuit_settings();
        apply(&mut *self.lock()?, &view)
    }
}

/// The parent circuit module can refresh and operate without releasing Inner.
pub(super) fn apply(inner: &mut Inner, view: &CircuitSettings<'_>) -> Result<bool> {
    if view.hash() == inner.policy_hash {
        return Ok(false);
    }
    assign_and_commit(inner, view.hash(), view.values(), Some(view))
}

// Preserve the existing raw-cache shape checks as a separate compatibility
// boundary. Real Policy views have canonical mapping structure and string hashes.
pub(super) fn apply_sensor_config(circuit: &CircuitBreaker, sensor: &Value) -> Result<bool> {
    let sensor = sensor
        .as_object()
        .ok_or_else(|| invalid("sensor config must be an object"))?;
    let hash = sensor
        .get("policy_hash")
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| invalid("policy hash must be a string"))
        })
        .transpose()?
        .unwrap_or("");
    let mut inner = circuit.lock()?;
    if hash == inner.policy_hash {
        return Ok(false);
    }
    let values = sensor
        .get("addons")
        .map(|value| {
            value
                .as_object()
                .ok_or_else(|| invalid("addons must be an object"))
        })
        .transpose()?
        .and_then(|addons| addons.get("circuit_breaker"))
        .map(|value| {
            value
                .as_object()
                .ok_or_else(|| invalid("circuit settings must be an object"))
        })
        .transpose()?;
    assign_and_commit(&mut inner, hash, values, None)
}

fn assign_and_commit(
    inner: &mut Inner,
    hash: &str,
    values: Option<&Map<String, Value>>,
    view: Option<&CircuitSettings<'_>>,
) -> Result<bool> {
    if let Some(values) = values {
        assign(&mut inner.settings, values, view)?;
    }
    // Source updates the last hash only after every assignment/set update returns.
    inner.policy_hash = hash.to_owned();
    Ok(true)
}

fn assign(
    settings: &mut Settings,
    values: &Map<String, Value>,
    view: Option<&CircuitSettings<'_>>,
) -> Result<()> {
    for (name, target) in [
        ("failure_threshold", &mut settings.failure_threshold),
        ("success_threshold", &mut settings.success_threshold),
        ("timeout_seconds", &mut settings.timeout_seconds),
        (
            "half_open_max_requests",
            &mut settings.half_open_max_requests,
        ),
    ] {
        if let Some(value) = values.get(name) {
            *target = operand(value, name, view);
        }
    }
    if let Some(value) = values.get("use_exponential_backoff") {
        // This existing bool field is observed only in a Python truth test.
        settings.use_exponential_backoff =
            temporal_value(view, &["use_exponential_backoff"]) || super::truthy(value);
    }
    for (name, target) in [
        ("max_timeout_seconds", &mut settings.max_timeout_seconds),
        ("backoff_multiplier", &mut settings.backoff_multiplier),
        ("jitter_factor", &mut settings.jitter_factor),
        ("streak_decay_seconds", &mut settings.streak_decay_seconds),
    ] {
        if let Some(value) = values.get(name) {
            *target = operand(value, name, view);
        }
    }
    if let Some(value) = values.get("excluded_domains") {
        extend_exclusions(settings, value, view)?;
    }
    Ok(())
}

fn temporal_value(view: Option<&CircuitSettings<'_>>, path: &[&str]) -> bool {
    view.is_some_and(|view| view.temporal_value(path).is_some())
}

// Retain only consumed field provenance. Stop at temporal nodes: their storage
// shape is not a second ordinary Python object that can be traversed or matched.
fn operand(value: &Value, field: &str, view: Option<&CircuitSettings<'_>>) -> CircuitValue {
    let Some(view) = view else {
        return value.clone().into();
    };
    let mut annotations = TimestampPaths::default();
    let mut pending = vec![(value, vec![field.to_owned()])];
    while let Some((value, path)) = pending.pop() {
        let borrowed: Vec<_> = path.iter().map(String::as_str).collect();
        if let Some(temporal) = view.temporal_value(&borrowed) {
            annotations.insert_value(&borrowed[1..], temporal.clone());
            continue;
        }
        match value {
            Value::Array(values) => {
                for (index, value) in values.iter().enumerate() {
                    let mut child = path.clone();
                    child.push(index.to_string());
                    pending.push((value, child));
                }
            }
            Value::Object(values) => {
                for (key, value) in values {
                    let mut child = path.clone();
                    child.push(key.clone());
                    let borrowed: Vec<_> = child.iter().map(String::as_str).collect();
                    if let Some(temporal) = view.temporal_key(&borrowed) {
                        annotations.insert_key(&borrowed[1..], temporal.clone());
                    }
                    pending.push((value, child));
                }
            }
            _ => {}
        }
    }
    CircuitValue::from_annotated(value.clone(), annotations)
}

fn extend_exclusions(
    settings: &mut Settings,
    value: &Value,
    view: Option<&CircuitSettings<'_>>,
) -> Result<()> {
    if temporal_value(view, &["excluded_domains"]) {
        return Err(failure_kind(
            ErrorKind::Type,
            "excluded domains are not iterable",
        ));
    }
    if !super::truthy(value) {
        return Ok(());
    }
    match value {
        Value::String(value) => settings
            .excluded_domains
            .extend(value.chars().map(|character| character.to_string())),
        Value::Object(values) => {
            // A dict update consumes keys only. Temporal keys are hashable but
            // cannot equal a string HTTP host; private storage IDs must not leak.
            for key in values.keys() {
                if view.is_none_or(|view| view.temporal_key(&["excluded_domains", key]).is_none()) {
                    settings.excluded_domains.insert(key.clone());
                }
            }
        }
        Value::Array(values) => {
            for (index, value) in values.iter().enumerate() {
                let index = index.to_string();
                if temporal_value(view, &["excluded_domains", &index]) {
                    continue;
                }
                match value {
                    Value::String(value) => {
                        settings.excluded_domains.insert(value.clone());
                    }
                    Value::Array(_) | Value::Object(_) => {
                        return Err(failure_kind(
                            ErrorKind::Type,
                            "excluded domain entry is not hashable",
                        ));
                    }
                    // Other hashable scalars cannot equal a string host.
                    _ => {}
                }
            }
        }
        _ => {
            return Err(failure_kind(
                ErrorKind::Type,
                "excluded domains are not iterable",
            ));
        }
    }
    Ok(())
}
