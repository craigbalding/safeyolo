//! Read-only lifecycle checks over adopted controls. Effects remain with the
//! deployment's agent, Factory and brief owners.
use crate::{Candidate, Choice, Kind, RequirementKind, adoption::Deployment};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Extract just the requested agent settings through the same composition used
/// for adoption. Later unrelated operator settings are not a restoration target.
pub fn agent_settings(
    candidate: &Candidate,
    deployment: &Deployment,
) -> Result<BTreeMap<String, Value>, String> {
    let mut base = toml_edit::DocumentMut::new();
    for actual in deployment.agents.values() {
        // Empty implicit tables are omitted by the TOML writer. This value
        // keeps the selected name present for compose; it is never an identity
        // assertion and is removed from the returned settings.
        base["agents"][actual]["agent_id"] = toml_edit::value("");
    }
    let source = crate::adoption::compose(candidate, &base.to_string(), deployment)?;
    let document: toml::Value = toml::from_str(&source).map_err(|error| error.to_string())?;
    let mut agents: BTreeMap<String, Value> = serde_json::from_value(
        serde_json::to_value(document).map_err(|error| error.to_string())?["agents"].clone(),
    )
    .map_err(|error| error.to_string())?;
    for settings in agents.values_mut() {
        settings
            .as_object_mut()
            .ok_or("agent settings must be an object")?
            .remove("agent_id");
    }
    // Native declarations are fixed. A permitted memory choice can subsequently
    // change through agent configure, without changing those fixed declarations.
    for selection in candidate.selections.values().filter(|selection| {
        selection.requirement.kind == RequirementKind::MemoryMb
            && selection.requirement.choice != Choice::Fixed
    }) {
        let logical = selection
            .requirement
            .subject
            .as_deref()
            .ok_or("memory needs an agent subject")?;
        let actual = deployment
            .agents
            .get(logical)
            .ok_or("memory agent binding missing")?;
        let mut fixed = false;
        for key in candidate.definitions.values() {
            let file = &candidate.files[key];
            if matches!(file.kind, Kind::Policy | Kind::Agents | Kind::Grants) {
                let document: toml::Value = toml::from_str(
                    std::str::from_utf8(&file.bytes).map_err(|error| error.to_string())?,
                )
                .map_err(|error| error.to_string())?;
                fixed |= document
                    .get("agents")
                    .and_then(|agents| agents.get(logical))
                    .and_then(|agent| agent.get("memory_mb"))
                    .is_some();
            }
        }
        if !fixed {
            agents
                .get_mut(actual)
                .ok_or("memory agent missing")?
                .as_object_mut()
                .ok_or("agent settings must be an object")?
                .remove("memory_mb");
        }
    }
    Ok(agents)
}

/// Identity comes from the adopted deployment, never an agent name in a copied
/// source tree. Requested settings are compared without resetting later policy.
pub fn check_agent(
    logical: &str,
    actual: &str,
    adopted_id: &str,
    current: &Value,
    requested: &Value,
    configuration_fields: &[&str],
) -> Result<(), String> {
    if current["agent_id"] != adopted_id {
        return Err(format!(
            "logical agent {logical} no longer binds to adopted identity {adopted_id}; review the selected deployment again"
        ));
    }
    for field in configuration_fields {
        if let Some(expected) = requested.get(*field)
            && current.get(*field) != Some(expected)
        {
            return Err(format!(
                "agent {actual} setting {field} differs from the adopted project; use its configuration owner or explicitly review changed project input"
            ));
        }
    }
    Ok(())
}

pub fn pending_restart(runtime: &Value, configured: &Value) -> bool {
    let launched = &runtime["launch_configuration"];
    if runtime["runtime_state"] != "running" || !launched.is_object() {
        return false;
    }
    let mut launched = launched.clone();
    let mut configured = configured.clone();
    if runtime["launcher"]["kind"] == "supervisor" {
        // The supervisor consumes this once at startup, separately from harness
        // arguments. It is not a saved model or launcher setting.
        for configuration in [&mut launched, &mut configured] {
            if let Some(args) = configuration["user_default_args"].as_array_mut() {
                args.retain(|arg| arg != "--confirm-fresh-identity");
            }
        }
    }
    for configuration in [&mut launched, &mut configured] {
        if configuration.get("disks").is_none_or(Value::is_null) {
            configuration["disks"] = serde_json::json!([]);
        }
    }
    [
        "folder",
        "cpus",
        "memory_mb",
        "mounts",
        "disks",
        "launcher",
        "host_script",
        "user_default_args",
    ]
    .iter()
    .any(|field| launched[*field] != configured[*field])
}

pub fn readiness(runtime: &Value, authentication: &Value) -> Value {
    let running = runtime["runtime_state"] == "running" && runtime["agent_state"] == "running";
    let authenticated = if authentication["configuration"] == "none" {
        true
    } else if authentication["configuration"] == "host-vault" {
        authentication["authorization"]["state"] == "configured"
            && authentication["vault"]["availability"] == "available"
    } else {
        authentication["local_login"]["state"] == "found"
    };
    json!({"running":running,"ready":running && runtime["exec"] == true
        && runtime["proxy_attachment"]["state"] == "ready" && authenticated,
        "authentication":if authenticated {"configured"} else {"unverified"},
        "provider_validity":"unknown; no model request was replayed"})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changed_disks_require_restart_only_while_running() {
        let configured = json!({"disks":["/build-storage:128G"]});
        let mut runtime = json!({"runtime_state":"running","launch_configuration":configured});
        assert!(!pending_restart(&runtime, &configured));
        for changed in [
            json!({"disks":[]}),
            json!({"disks":["/build-storage:256G"]}),
        ] {
            assert!(pending_restart(&runtime, &changed));
        }
        runtime["runtime_state"] = json!("stopped");
        assert!(!pending_restart(&runtime, &json!({"disks":[]})));
        runtime = json!({"runtime_state":"running","launch_configuration":{}});
        assert!(!pending_restart(&runtime, &json!({"disks":[]})));
    }

    #[test]
    fn a_changed_cpu_request_requires_restart_of_a_running_agent() {
        let configured = json!({"cpus":8});
        let mut runtime = json!({"runtime_state":"running","launch_configuration":configured});
        assert!(!pending_restart(&runtime, &configured));
        let changed = json!({"cpus":10});
        assert!(pending_restart(&runtime, &changed));
        runtime["runtime_state"] = json!("stopped");
        assert!(!pending_restart(&runtime, &changed));
    }

    #[test]
    fn fresh_identity_confirmation_does_not_make_an_unchanged_factory_need_restart() {
        let configured = json!({"launcher":"supervisor","memory_mb":512,
            "user_default_args":["--model","required-review-model"]});
        let mut runtime = json!({"runtime_state":"running","launcher":{"kind":"supervisor","source":"agent"},
            "launch_configuration":configured});
        runtime["launch_configuration"]["user_default_args"] = json!([
            "--confirm-fresh-identity",
            "--model",
            "required-review-model"
        ]);
        assert!(!pending_restart(&runtime, &configured));
        assert!(!pending_restart(&runtime, &runtime["launch_configuration"]));
        let mut changed = configured.clone();
        changed["user_default_args"] = json!(["--model", "different-model"]);
        assert!(pending_restart(&runtime, &changed));
        changed = configured.clone();
        changed["memory_mb"] = json!(1024);
        assert!(pending_restart(&runtime, &changed));
        runtime["launcher"] = json!({"kind":"tmux-window","source":"agent"});
        assert!(pending_restart(&runtime, &configured));
    }

    #[test]
    fn identity_and_fixed_model_are_checked_without_narrowing_other_authority() {
        let current = json!({"agent_id":"ag-one","user_default_args":["--model","required"],
            "memory_mb":2048,"hosts":{"inherited":{"egress":"allow"}}});
        let requested = json!({"user_default_args":["--model","required"],"memory_mb":2048});
        let fields = ["user_default_args", "memory_mb"];
        assert!(check_agent("reviewer", "local", "ag-one", &current, &requested, &fields).is_ok());
        assert!(
            check_agent(
                "reviewer", "local", "ag-other", &current, &requested, &fields
            )
            .is_err()
        );
        let mut changed = current;
        changed["user_default_args"] = json!(["--model", "replacement"]);
        assert!(
            check_agent("reviewer", "local", "ag-one", &changed, &requested, &fields)
                .unwrap_err()
                .contains("user_default_args")
        );
    }

    #[test]
    fn running_is_separate_from_authentication_and_readiness() {
        let runtime = json!({"runtime_state":"running","agent_state":"running","exec":true,
            "proxy_attachment":{"state":"ready"}});
        assert_eq!(readiness(&runtime, &json!({}))["ready"], false);
        assert_eq!(
            readiness(&runtime, &json!({"local_login":{"state":"found"}}))["ready"],
            true
        );
        assert_eq!(
            readiness(
                &runtime,
                &json!({"configuration":"host-vault","authorization":{"state":"configured"},"vault":{"availability":"locked"}})
            )["ready"],
            false
        );
    }
}
