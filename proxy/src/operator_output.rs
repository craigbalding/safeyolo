//! Operator rendering lives in the owning CLI component; saved policy and
//! selected-instance command recovery retain their existing proxy owners.

use crate::Error;
use serde_json::Value;

pub use safeyolo_operator_cli::operator_output::{
    coord, decision_tier1, decision_tier2, evidence, fence_untrusted, field, format_unix_millis,
    format_unix_seconds, json, json_requested, path, render_decision_tier1, render_decision_tier2,
    render_table, rows, set_json_requested, table, terminal_columns, text, without_json,
};
pub use safeyolo_operator_cli::operator_output::{timeline_time, work_timeline};

pub fn instance_command(config: &std::path::Path) -> Result<String, Error> {
    crate::host_platform::with_config(
        config.to_owned(),
        crate::host_lifecycle::current_instance_command,
    )
}

pub fn policy(value: &Value) -> Result<(), Error> {
    let defaults = if !json_requested()
        && value
            .get("effective")
            .or_else(|| value.get("saved"))
            .is_some()
    {
        crate::policy::parse_toml_document(include_str!("../config/native/policy.toml"))?
    } else {
        Value::Null
    };
    safeyolo_operator_cli::operator_output::policy(value, &defaults)
}

/// Inspect the selected saved policy through the same loader as activation.
/// The absence of the Admin API cannot establish which policy is active.
pub fn saved_policy(config: &std::path::Path, error: &str) -> Result<Value, Error> {
    let config = crate::native_config::read(config)?;
    let path = config
        .policy_file
        .ok_or("this instance has no saved policy selected")?;
    let policy = crate::policy::Policy::from_native_candidate(
        &path,
        path.parent().ok_or("policy has no parent directory")?,
    )?;
    let mut value = policy
        .native_view(&path)
        .ok_or("saved native policy unavailable")?;
    value["saved"] = value
        .as_object_mut()
        .unwrap()
        .remove("effective")
        .unwrap_or(Value::Null);
    value["status"] = Value::String("saved_only; active policy unavailable".into());
    value["policy_file"] = serde_json::json!(path);
    value["active_error"] = Value::String(error.into());
    Ok(value)
}
