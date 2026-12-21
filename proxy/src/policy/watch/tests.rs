//! Central dependency discovery, metadata changes and owned restoration.
use super::*;
use serde_json::json;
use std::{
    sync::Arc,
    time::{Duration, UNIX_EPOCH},
};

fn put(path: &Path, text: &str, nanoseconds: i128) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
    let duration = Duration::from_nanos(nanoseconds.unsigned_abs().try_into().unwrap());
    let modified = if nanoseconds < 0 {
        UNIX_EPOCH - duration
    } else {
        UNIX_EPOCH + duration
    };
    fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(modified))
        .unwrap();
}
fn accepted(path: &Path, previous: Option<&Policy>) -> Policy {
    let mut policy = Policy::from_path_at(path, 0.0).unwrap();
    policy.observe_baseline_files(previous).unwrap();
    policy
}

#[test]
fn baseline_replacement_same_timestamp_rewrite_deletion_and_recovery_are_visible() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("policy.json");
    put(&path, "{}", 100_000_000_000);
    let unobserved = Policy::from_path_at(&path, 0.0).unwrap();
    assert!(!unobserved.baseline_files_changed().unwrap());
    let mut policy = accepted(&path, None);
    for _ in 0..10 {
        assert!(!policy.baseline_files_changed().unwrap());
    }
    // Same inode, length and mtime. Change time identifies the write.
    put(&path, "[]", 100_000_000_000);
    assert!(policy.baseline_files_changed().unwrap());
    put(&path, "{}", 100_000_000_000);
    policy.observe_baseline_files(None).unwrap();
    let replacement = directory.path().join("replacement.json");
    put(&replacement, "{}", 100_000_000_000);
    fs::rename(replacement, &path).unwrap();
    assert!(policy.baseline_files_changed().unwrap());
    policy.observe_baseline_files(None).unwrap();
    fs::remove_file(&path).unwrap();
    assert!(policy.baseline_files_changed().unwrap());
    assert!(policy.observe_baseline_files(None).is_err());
    put(&path, "{}", 90_000_000_000);
    assert!(policy.baseline_files_changed().unwrap());
    policy.observe_baseline_files(None).unwrap();
    assert!(!policy.baseline_files_changed().unwrap());
}

#[test]
fn dependency_observation_tracks_each_declared_list_including_absent_and_unused_files() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("policy.json");
    let low = directory.path().join("low.list");
    let high = directory.path().join("high.list");
    let absent = directory.path().join("absent.list");
    put(&low, "low.invalid", 20_000_000_000);
    put(&high, "high.invalid", 90_000_000_000);
    put(
        &path,
        &json!({"lists":{"low":"low.list", "high":high, "absent":"absent.list"}}).to_string(),
        100_000_000_000,
    );
    let policy = accepted(&path, None);
    assert_eq!(policy.file_times.as_ref().unwrap().lists.files.len(), 3);
    assert!(!policy.baseline_files_changed().unwrap());
    put(&low, "new.invalid", 20_000_000_000);
    assert!(
        policy.baseline_files_changed().unwrap(),
        "an unchanged maximum cannot hide another list's edit"
    );
    let policy = accepted(&path, None);
    fs::remove_file(&low).unwrap();
    assert!(policy.baseline_files_changed().unwrap());
    let policy = accepted(&path, None);
    put(&absent, "now.invalid", 1_000_000_000);
    assert!(policy.baseline_files_changed().unwrap());
}

#[test]
fn new_policy_dependencies_replace_the_previous_observations() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("policy.toml");
    let old = directory.path().join("old.list");
    let new = directory.path().join("new.list");
    put(&old, "old.invalid", 10_000_000_000);
    put(&new, "new.invalid", 10_000_000_000);
    put(
        &path,
        "[lists]\nselected='old.list'\n[hosts.'$selected']\negress='allow'\n",
        20_000_000_000,
    );
    let mut policy = Policy::from_native_path(&path).unwrap();
    policy.observe_baseline_files(None).unwrap();
    put(
        &path,
        "[lists]\nselected='new.list'\n[hosts.'$selected']\negress='allow'\n",
        20_000_000_000,
    );
    assert!(policy.baseline_files_changed().unwrap());
    let mut replacement = Policy::from_native_path(&path).unwrap();
    replacement.observe_baseline_files(Some(&policy)).unwrap();
    put(&old, "old.changed", 10_000_000_000);
    assert!(!replacement.baseline_files_changed().unwrap());
    put(&new, "new.changed", 10_000_000_000);
    assert!(replacement.baseline_files_changed().unwrap());
}

#[test]
fn addon_and_feed_creation_replacement_and_removal_are_observed() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("policy.json");
    put(&path, "{}", 0);
    for name in ["addons.yaml", "policy-feeds.toml"] {
        let sibling = directory.path().join(name);
        let policy = accepted(&path, None);
        put(&sibling, "", 0);
        assert!(policy.baseline_files_changed().unwrap());
        let policy = accepted(&path, None);
        let replacement = directory.path().join("replacement");
        put(&replacement, "", 0);
        fs::rename(replacement, &sibling).unwrap();
        assert!(policy.baseline_files_changed().unwrap());
        let policy = accepted(&path, None);
        fs::remove_file(sibling).unwrap();
        assert!(policy.baseline_files_changed().unwrap());
    }
}

#[test]
fn native_restoration_keeps_saved_dependencies_and_later_edits_visible() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("policy.toml");
    let active_list = directory.path().join("active.list");
    let saved_list = directory.path().join("saved.list");
    put(&active_list, "chosen.example", 20_000_000_000);
    put(&saved_list, "saved.example", 40_000_000_000);
    put(
        &path,
        "[lists]\nactive='active.list'\n[hosts.'$active']\negress='allow'\n",
        30_000_000_000,
    );
    let mut live = Policy::from_native_path(&path).unwrap();
    live.observe_baseline_files(None).unwrap();
    let active = live.native_view(&path).unwrap();
    let previous = live.clone();
    let saved = "[lists]\nsaved='saved.list'\n[hosts.'$saved']\negress='allow'\n";
    let lists = Policy::saved_list_files(&path, saved).unwrap();
    put(&path, saved, 60_000_000_000);
    live.observe_restored_native_file(lists).unwrap();
    assert!(!live.baseline_files_changed().unwrap());
    assert_eq!(live.native_view(&path).unwrap(), active);
    let evaluations = previous.engine_stats().unwrap()["evaluations"]
        .as_u64()
        .unwrap();
    live.evaluate(
        crate::policy::NetworkRequest {
            agent: None,
            host: "chosen.example",
            port: None,
            method: "GET",
            path: "/",
        },
        0.,
        false,
    )
    .unwrap();
    assert_eq!(
        previous.engine_stats().unwrap()["evaluations"],
        evaluations + 1
    );
    // A later edit to an inactive saved dependency must still be detected.
    put(&saved_list, "other.example", 40_000_000_000);
    assert!(live.baseline_files_changed().unwrap());
    let lists = Policy::saved_list_files(&path, saved).unwrap();
    put(&saved_list, "later.example", 40_000_000_000);
    put(&path, saved, 70_000_000_000);
    live.observe_restored_native_file(lists).unwrap();
    assert!(
        live.baseline_files_changed().unwrap(),
        "restoration must keep the pre-restore dependency observation"
    );
}

#[test]
fn discovery_keeps_decode_and_path_error_boundaries_without_idle_parsing() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("policy.json");
    for source in [
        "null",
        "false",
        "0",
        "\"\"",
        "[]",
        "{}",
        "{",
        "NaN",
        r#"{"lists":42}"#,
    ] {
        assert!(source_list_files(&path, source).unwrap().files.is_empty());
    }
    for source in ["true", "42", "\"owned\"", "[42]"] {
        assert_eq!(
            source_list_files(&path, source).unwrap_err().kind,
            ErrorKind::Invalid
        );
    }
    assert_eq!(
        source_list_files(&path, &json!({"lists":{"bad":"nul\0path"}}).to_string())
            .unwrap_err()
            .kind,
        ErrorKind::Invalid
    );
    put(&path, "{}", 20_000_000_000);
    let mut policy = accepted(&path, None);
    let original = policy.file_times.clone();
    put(
        &path,
        &json!({"lists":{"bad":"nul\0path"}}).to_string(),
        20_000_000_000,
    );
    assert!(policy.baseline_files_changed().unwrap());
    assert!(policy.observe_baseline_files(None).is_err());
    assert_eq!(
        policy.file_times, original,
        "failed preparation cannot consume observations"
    );
    put(&path, "{}", 20_000_000_000);
    policy.observe_baseline_files(None).unwrap();
    let addon = directory.path().join("addons.yaml");
    std::os::unix::fs::symlink("x".repeat(256), &addon).unwrap();
    assert_eq!(
        policy.baseline_files_changed().unwrap_err().kind,
        ErrorKind::Read
    );
}

#[test]
fn source_mutation_and_task_changes_retain_file_observations_and_state_owners() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("policy.json");
    put(&path, "{}", 10_000_000_000);
    let policy = accepted(&path, None)
        .with_task_source("permissions: []", Format::Yaml)
        .unwrap();
    let changed = policy
        .reload_from_source_at(
            r#"{"hosts":{"owned.invalid":{"egress":"allow"}}}"#,
            Format::Json,
            0.0,
        )
        .unwrap();
    assert_eq!(changed.file_times, policy.file_times);
    assert_eq!(changed.baseline_path, policy.baseline_path);

    assert!(Arc::ptr_eq(
        &changed.task.as_ref().unwrap().baseline,
        &policy.task.as_ref().unwrap().baseline
    ));
    assert_eq!(changed.without_task().file_times, policy.file_times);
    assert_eq!(
        changed
            .with_task_source("permissions: []", Format::Yaml)
            .unwrap()
            .file_times,
        policy.file_times
    );
}
