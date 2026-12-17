//! Baseline load evidence at the Runtime's rejected or accepted boundary.

use std::{io::Write, path::Path, sync::Arc};

use serde_json::json;

use crate::{
    Error,
    audit::{Event, Kind, Severity, Writer},
    policy::{self, Policy, PolicyLoadError, PolicyLoadStage},
    services::Registry,
};

pub(crate) fn load_native(
    path: &Path,
    registry: Option<Arc<Registry>>,
    previous: Option<&Policy>,
    writer: &Writer,
) -> Result<Policy, Error> {
    let _lock = crate::approvals::lock_policy(path)?;
    load_native_locked(path, registry, previous, writer)
}

pub(crate) fn load_native_locked(
    path: &Path,
    registry: Option<Arc<Registry>>,
    previous: Option<&Policy>,
    writer: &Writer,
) -> Result<Policy, Error> {
    let observed = Policy::capture_native_baseline_files(path, previous)?;
    let source = zeroize::Zeroizing::new(std::fs::read_to_string(path)?);
    load_native_source_locked(path, &source, registry, previous, writer, observed)
}

pub(crate) fn load_native_source_locked(
    path: &Path,
    source: &str,
    registry: Option<Arc<Registry>>,
    previous: Option<&Policy>,
    writer: &Writer,
    mut observed: policy::watch::PolicyFileTimes,
) -> Result<Policy, Error> {
    let now = policy::current_time_ms();
    let (mut candidate, expired) =
        Policy::native_source_with_expired_hosts(source, path, registry, now, previous)?;
    if !expired.is_empty() {
        let replacement_time =
            policy::expiry::persist_expired_hosts_locked(path, &expired, Some(source))?;
        if let Some(time) = replacement_time {
            observed.record_own_expiry_write(time);
        }
        candidate.set_native_source(std::fs::read_to_string(path)?);
    }
    if let Some(previous) = previous {
        candidate.retain_runtime_state(previous);
    }
    candidate.adopt_baseline_files(observed);
    if writer
        .emit(native_event("ops.policy_loaded", "Policy loaded"))
        .is_err()
    {
        evidence_failure("accepted");
    }
    Ok(candidate)
}

pub(crate) fn native_event(event: &str, summary: &str) -> Event {
    Event::new(event, Kind::Ops, Severity::Medium, summary)
}

pub(crate) fn load(
    path: &Path,
    registry: Option<Arc<Registry>>,
    previous: Option<&Policy>,
    writer: &Writer,
) -> Result<Policy, Error> {
    let (mut observed, early_observation_error) =
        match Policy::capture_baseline_files(path, previous) {
            Ok(times) => (times, None),
            // Still run the source loader so a missing or invalid baseline retains
            // its established error stage and audit event. No candidate with a
            // failed early observation can be published.
            Err(error) => (Default::default(), Some(error)),
        };
    let result = Policy::load_runtime_baseline_at(
        path,
        registry,
        policy::current_time_ms(),
        previous,
        &mut observed,
    );
    let mut policy = result.map_err(|failure| {
        if writer.emit(rejected(&failure)).is_err() {
            evidence_failure("rejected");
        }
        // Evidence failure must not replace the rejected configuration's cause.
        Box::new(failure.error) as Error
    })?;
    if let Some(error) = early_observation_error {
        return Err(observation_error(writer, error));
    }
    // Retain the late validation/error boundary, then use the earlier source
    // watermark. A write during compilation must remain visible to the watcher.
    policy
        .observe_baseline_files(previous)
        .map_err(|error| observation_error(writer, error))?;
    policy.adopt_baseline_files(observed);
    Ok(policy)
}

fn observation_error(writer: &Writer, error: policy::PolicyError) -> Error {
    if writer.emit(failed(&error.message)).is_err() {
        evidence_failure("rejected");
    }
    Box::new(error)
}

pub(crate) fn accepted(policy: Option<&Policy>, writer: &Writer) {
    let Some(count) = policy.and_then(Policy::baseline_permissions_count) else {
        return;
    };
    let mut event = Event::new(
        "ops.policy_reload",
        Kind::Ops,
        Severity::Medium,
        format!("Baseline policy reloaded: {count} permissions"),
    );
    event.addon = Some("policy-loader".into());
    event.details = json!({"policy_type":"baseline", "permissions_count":count}).into();
    if let Err(error) = writer.emit(event) {
        // Source attempts one policy_error after a success submission fails.
        // Retain that event, but keep the already accepted native snapshot and
        // load result. Audit availability cannot roll back only its catalog.
        let _ = writer.emit(failed(&error.to_string()));
        evidence_failure("accepted");
    }
}

fn rejected(failure: &PolicyLoadError) -> Event {
    if matches!(
        failure.stage,
        PolicyLoadStage::Read | PolicyLoadStage::Decode(_) | PolicyLoadStage::JsonNull
    ) && failure.error.kind != policy::ErrorKind::Unsupported
    {
        let mut event = Event::new(
            "ops.policy_error",
            Kind::Ops,
            Severity::High,
            "Baseline policy file not found or invalid",
        );
        event.addon = Some("policy-loader".into());
        event.details =
            json!({"policy_type":"baseline", "error":"File not found or invalid"}).into();
        event
    } else {
        failed(&failure.error.message)
    }
}

fn failed(message: &str) -> Event {
    let mut event = Event::new(
        "ops.policy_error",
        Kind::Ops,
        Severity::High,
        format!("Baseline policy load failed: {message}"),
    );
    event.addon = Some("policy-loader".into());
    event.details = json!({"policy_type":"baseline", "error":message}).into();
    event
}

fn evidence_failure(outcome: &str) {
    let _ = writeln!(
        std::io::stderr().lock(),
        "Baseline policy {outcome}; policy audit submission failed"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn captured_native_source_keeps_a_later_saved_edit_visible() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("policy.toml");
        let original = "[hosts.'changed.invalid']\negress='deny'\n";
        std::fs::write(&path, original).unwrap();
        std::fs::File::open(&path)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(1000))
            .unwrap();
        let observed = Policy::capture_native_baseline_files(&path, None).unwrap();
        let captured = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, original.replace("deny", "allow")).unwrap();
        std::fs::File::open(&path)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(2000))
            .unwrap();
        let writer = Writer::new(directory.path().join("audit.jsonl"), Default::default());
        let candidate =
            load_native_source_locked(&path, &captured, None, None, &writer, observed).unwrap();
        assert_eq!(candidate.native_source_text(), Some(original));
        let decision = candidate
            .evaluate(
                policy::NetworkRequest {
                    agent: None,
                    host: "changed.invalid",
                    port: Some(80),
                    method: "GET",
                    path: "/",
                },
                policy::current_time_ms(),
                false,
            )
            .unwrap();
        assert_eq!(decision.effect, policy::Effect::Deny);
        assert!(candidate.baseline_files_changed().unwrap());
        assert!(writer.shutdown(Duration::from_secs(5)).unwrap());
    }

    #[test]
    fn expiry_write_after_a_concurrent_policy_change_keeps_the_earlier_watermark() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("policy.toml");
        let original = "version = '2.0'\n[hosts]\n'expired.invalid'={egress='deny',expires=2001-01-01T00:00:00Z}\n";
        std::fs::write(&path, original).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_times(
                std::fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(1000)),
            )
            .unwrap();
        let changed = format!("{original}'new.invalid'={{egress='allow'}}\n");
        let changed_path = path.clone();
        policy::after_next_baseline_read(move || std::fs::write(changed_path, changed).unwrap());
        let writer = Writer::new(directory.path().join("audit.jsonl"), Default::default());
        let candidate = load(&path, None, None, &writer).unwrap();
        assert!(
            candidate.baseline().unwrap().unwrap()["hosts"]
                .get("new.invalid")
                .is_none()
        );
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("new.invalid")
        );
        assert!(candidate.baseline_files_changed().unwrap());
        assert!(writer.shutdown(Duration::from_secs(5)).unwrap());
    }

    #[test]
    fn post_compile_observation_failure_keeps_prior_policy_and_reports_processing_error() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("policy.json");
        std::fs::write(
            &path,
            r#"{"metadata":{"description":"accepted"},"permissions":[]}"#,
        )
        .unwrap();
        let audit_path = directory.path().join("audit.jsonl");
        let writer = Writer::new(audit_path.clone(), Default::default());
        let previous = load(&path, None, None, &writer).unwrap();
        std::fs::write(
            &path,
            json!({
                "metadata":{"description":"candidate"}, "permissions":[],
                "lists":{"unused":"owned\0list"}
            })
            .to_string(),
        )
        .unwrap();
        // The unused list does not participate in compilation. Source still
        // observes every raw string list path after publishing its baseline.
        let mut candidate = Policy::from_path(&path).unwrap();
        let expected = candidate
            .observe_baseline_files(Some(&previous))
            .unwrap_err();
        let error = load(&path, None, Some(&previous), &writer).unwrap_err();
        let error = error.downcast_ref::<policy::PolicyError>().unwrap();
        assert_eq!(error.kind, expected.kind);
        assert_eq!(error.message, expected.message);
        assert_eq!(
            previous.baseline().unwrap().unwrap()["metadata"]["description"],
            "accepted"
        );
        assert!(writer.shutdown(Duration::from_secs(5)).unwrap());
        let rows: Vec<Value> = std::fs::read_to_string(audit_path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(rows.len(), 1);
        let mut event = rows[0].clone();
        assert!(
            event
                .as_object_mut()
                .unwrap()
                .remove("ts")
                .unwrap()
                .is_string()
        );
        assert_eq!(
            event,
            json!({
                "schema_version":2, "event":"ops.policy_error", "kind":"ops",
                "severity":"high", "addon":"policy-loader",
                "summary":format!("Baseline policy load failed: {}", expected.message),
                "details":{"policy_type":"baseline", "error":expected.message}
            })
        );
    }

    #[test]
    fn eight_actual_source_loads_match_complete_canonical_event_envelopes() {
        let fixture: Value =
            serde_json::from_str(include_str!("../tests/policy_reload_source.json")).unwrap();
        let names = [
            "iam_success",
            "host_centric_count_excludes_pre_simple",
            "empty_yaml_is_empty_policy",
            "null_yaml_is_empty_policy",
            "empty_toml_is_empty_policy",
            "missing_file_fixed_error",
            "invalid_json_fixed_error",
            "null_json_fixed_error",
        ];
        for name in names {
            let row = fixture["rows"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["input"]["name"] == name)
                .unwrap();
            let directory = tempfile::tempdir().unwrap();
            let file = &row["input"]["file"];
            let path = directory.path().join(file["path"].as_str().unwrap());
            if file["missing"] != true {
                let content = file["text"]
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| file["document"].to_string());
                std::fs::write(&path, content).unwrap();
            }
            let audit_path = directory.path().join("audit.jsonl");
            let writer = Writer::new(audit_path.clone(), Default::default());
            let policy = load(&path, None, None, &writer);
            assert_eq!(policy.is_ok(), row["return"] == true, "{name}");
            if let Ok(policy) = policy {
                accepted(Some(&policy), &writer);
            }
            assert!(writer.shutdown(Duration::from_secs(5)).unwrap());
            let actual: Vec<Value> = std::fs::read_to_string(audit_path)
                .unwrap()
                .lines()
                .map(|line| {
                    let mut value = crate::audit::parse_record(line).unwrap();
                    assert_eq!(
                        value
                            .as_object_mut()
                            .unwrap()
                            .shift_remove("schema_version"),
                        Some(json!(2))
                    );
                    value["ts"] = "<canonical timestamp>".into();
                    value
                })
                .collect();
            let expected: Vec<Value> = row["attempts"]
                .as_array()
                .unwrap()
                .iter()
                .map(|attempt| {
                    let mut payload = attempt["event"].clone();
                    payload
                        .as_object_mut()
                        .unwrap()
                        .shift_remove("schema_version");
                    payload
                })
                .collect();
            assert_eq!(actual, expected, "{name}");
            for (actual, expected) in actual.iter().zip(&expected) {
                assert_eq!(
                    actual["details"]
                        .as_object()
                        .unwrap()
                        .keys()
                        .collect::<Vec<_>>(),
                    expected["details"]
                        .as_object()
                        .unwrap()
                        .keys()
                        .collect::<Vec<_>>()
                );
            }
        }
    }
}
