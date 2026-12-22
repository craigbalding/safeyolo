//! Synthetic report integration; never calls the serving-process sampler.

use super::*;
use crate::memory_monitor::{MemorySample, SampleError};

const SAMPLE: fn() -> Result<MemorySample, SampleError> = || {
    Ok(MemorySample {
        rss_kb: 1280.into(),
        peak_kb: 2560.into(),
    })
};

fn runtime(directory: &std::path::Path) -> Runtime {
    std::fs::write(directory.join("policy.json"), r#"{"permissions":[]}"#).unwrap();
    let config = serde_json::from_value(json!({
        "listeners":[{"agent_id":"alice","socket_path":directory.join("unused.sock")}],
        "policy_file":directory.join("policy.json"),
        "data_dir":directory.join("data"),
        "readiness_file":directory.join("ready"),
        "audit_log_path":directory.join("audit.jsonl"),
        "flow_store_enabled":false,
        "flow_store_db_path":directory.join("unused.sqlite3"),
        "circuit_state_file":""
    }))
    .unwrap();
    Runtime::new(config, "owned", None, None).unwrap()
}

#[test]
fn memory_is_first_in_the_native_lane_and_reports_the_shared_owner() {
    let directory = tempfile::tempdir().unwrap();
    let runtime = runtime(directory.path());
    runtime
        .memory_monitor
        .client_connected("owned", || 10.)
        .unwrap();
    runtime
        .memory_monitor
        .request(
            "owned",
            "first.invalid",
            &runtime.audit,
            || Ok(3),
            || 11.,
            SAMPLE,
        )
        .unwrap();
    runtime
        .memory_monitor
        .response("owned", true, false, || Ok(5))
        .unwrap();
    runtime
        .memory_monitor
        .request(
            "owned",
            "second.invalid",
            &runtime.audit,
            || Ok(1),
            || 13.,
            SAMPLE,
        )
        .unwrap();
    let expected = runtime
        .memory_monitor
        .get_stats(SAMPLE, || 15.9)
        .unwrap()
        .render_json(false)
        .unwrap();
    for _ in 0..2 {
        let report = document_with_memory(&runtime, SAMPLE, || 15.9, false);
        let fields = report.as_object().unwrap();
        assert_eq!(
            fields.keys().map(String::as_str).collect::<Vec<_>>(),
            [
                "proxy",
                "memory-monitor",
                "agents",
                "policy-engine",
                "network-guard",
                "credential-guard",
                "circuit-breaker",
                "test-context",
                "flow-recorder",
                "request-logger",
                "metrics",
                "observations",
                "observation_source",
                "active_requests",
                "proxy_latency"
            ]
        );
        assert_eq!(
            fields["memory-monitor"].render_json(false).unwrap(),
            expected
        );
        let policy: serde_json::Value =
            serde_json::from_str(&fields["policy-engine"].render_json(false).unwrap()).unwrap();
        assert_eq!(policy["engine_version"], "pdp-0.1.0");
        assert_eq!(policy["task_policies"], 0);
    }
    assert!(!directory.path().join("audit.jsonl").exists());
    assert!(!directory.path().join("unused.sqlite3").exists());
}

#[test]
fn failed_memory_report_is_contained_and_later_owner_reports_remain() {
    let directory = tempfile::tempdir().unwrap();
    let runtime = runtime(directory.path());
    let report = document_with_memory(
        &runtime,
        || Err(SampleError::Index),
        || panic!("sample failure must precede clock"),
        false,
    );
    let fields = report.as_object().unwrap();
    assert_eq!(
        fields["memory-monitor"].render_json(false).unwrap(),
        r#"{"error": "IndexError: memory monitor operation failed"}"#
    );
    assert_eq!(
        fields["agents"].render_json(false).unwrap(),
        runtime
            .agent_activity
            .report(&runtime.config.listeners, crate::circuit_runtime::now())
            .unwrap()
            .render_json(false)
            .unwrap()
    );
    assert!(
        fields.contains_key("flow-recorder")
            && fields.contains_key("request-logger")
            && fields.contains_key("metrics")
    );
    assert!(!directory.path().join("audit.jsonl").exists());
}
