//! Classify native trace evidence for Doctor and the shipped agent graphs.
//! Only observed steps can identify a control. No graph text runs on the host.
use serde_json::{Value, json};

#[derive(PartialEq)]
pub(crate) enum Execution<'a> {
    Evaluated(&'a str),
    ControlDisabled,
    PolicyDisabled,
    PriorResponse,
    NotLoaded,
    Error,
    UnknownBypass,
    Unknown,
}

pub(crate) fn execution(step: &Value) -> Execution<'_> {
    use Execution::*;
    match step["state"].as_str() {
        Some("evaluated") => step["outcome"].as_str().map_or(Unknown, Evaluated),
        Some("bypassed") => match step["reason"].as_str() {
            Some("control_disabled") => ControlDisabled,
            Some("policy_disabled") => PolicyDisabled,
            Some("prior_response") => PriorResponse,
            _ => UnknownBypass,
        },
        Some("not_loaded") => NotLoaded,
        Some("error") => Error,
        _ => Unknown,
    }
}

/// Zero-based step indices preserve repeated observations of the same hook.
pub(crate) fn nodes(trace: &Value) -> Value {
    use Execution::*;
    if trace["truncated"] == true || trace["incomplete"] == true {
        return json!([{"node":"cls.trace_truncated"}]);
    }
    let mut matches = Vec::new();
    if trace["truncated"] != false || trace["incomplete"] != false {
        return Value::Array(matches);
    }
    for (index, step) in trace["steps"].as_array().into_iter().flatten().enumerate() {
        let (Some(control), Some(hook)) = (step["control"].as_str(), step["hook"].as_str()) else {
            continue;
        };
        let mut add = |node: &str| matches.push(json!({"node":node,"step":index}));
        let state = execution(step);
        match (&state, control, hook) {
            (ControlDisabled, _, _) => add("cls.trace_bypassed_control_disabled"),
            (PolicyDisabled, _, _) => add("cls.trace_bypassed_policy_disabled"),
            (PriorResponse, _, _) => add("cls.trace_bypassed_prior_response"),
            (NotLoaded, _, _) => add("cls.trace_not_loaded"),
            (Error, _, _) => add("cls.trace_error"),
            (Evaluated("allowed"), "network" | "circuits" | "test_context", "request")
            | (Evaluated("no_detection"), "credentials", "request")
            | (Evaluated("no_match"), "patterns", "request")
            | (Evaluated("not_a_gateway_request"), "services", "request")
            | (Evaluated("not_target_host"), "test_context", "request") => {
                add("cls.trace_evaluated_normal")
            }
            _ => {}
        }
        if (control, hook) == ("credentials", "request") {
            match state {
                Evaluated("no_detection") => add("cls.credguard_trace_no_detection"),
                Evaluated("detected") => add("cls.credguard_trace_detected"),
                PolicyDisabled => add("cls.credguard_trace_policy_disabled"),
                PriorResponse => add("cls.credguard_trace_prior_response"),
                NotLoaded => add("cls.credguard_trace_not_loaded"),
                Error => add("cls.credguard_trace_error"),
                _ => {}
            }
        }
    }
    Value::Array(matches)
}
