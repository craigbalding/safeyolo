use super::*;

#[tokio::test]
async fn lifecycle_commands_keep_readable_policy_and_refuse_invalid_writes() {
    let root = work_fixture();
    std::fs::create_dir_all(root.path().join("agents/worker")).unwrap();
    let path = root.path().join("policy.toml");
    std::fs::write(&path, "# Operator policy\nbudget = 18446744073709551615\n\n# Worker settings\n[agents.worker]\nagent_id='worker'\n# Worker cutoff\nlifecycle = { mode='on_demand', stop_after_seconds=30 }\n").unwrap();
    let input = root.path().join("lifecycle.json");
    std::fs::write(&input, r#"{"mode":"on_demand","stop_after_seconds":40}"#).unwrap();
    host_platform::in_instance(root.path().to_owned(), async {
        for (operation, paused) in [("configure", false), ("pause", true), ("resume", false)] {
            command(
                "worker",
                operation,
                (operation == "configure").then(|| input.to_str().unwrap()),
            )
            .await
            .unwrap();
            let saved = std::fs::read_to_string(&path).unwrap();
            for expected in [
                "# Operator policy",
                "# Worker settings",
                "# Worker cutoff",
                "[agents.worker.lifecycle]",
            ] {
                assert!(saved.contains(expected), "{saved}");
            }
            assert!(!saved.contains("lifecycle = {"), "{saved}");
            let value = crate::policy::parse_toml_document(&saved).unwrap();
            assert_eq!(value["budget"].as_u64(), Some(u64::MAX));
            assert_eq!(value["agents"]["worker"]["lifecycle"]["paused"], paused);
            assert_eq!(
                value["agents"]["worker"]["lifecycle"]["stop_after_seconds"],
                40
            );
        }
        let saved = std::fs::read(&path).unwrap();
        std::fs::write(&input, r#"{"mode":"on_demand","stop_after_seconds":0}"#).unwrap();
        assert!(
            command("worker", "configure", input.to_str())
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), saved);
    })
    .await;
}

fn runtime(root: &Path) -> RuntimeState {
    std::sync::Arc::new(std::sync::RwLock::new(std::sync::Arc::new(
        crate::Runtime::new_with_coord(
            crate::native_config::read(&root.join("config.toml")).unwrap(),
            "lifecycle-test",
            None,
            None,
            crate::coord_support::noop_coord(),
        )
        .unwrap(),
    )))
}

#[tokio::test]
async fn active_and_offline_configuration_stay_distinct_and_waits_recheck_identity() {
    let root = work_fixture();
    host_platform::in_instance(root.path().to_owned(), async {
        let source = "[agents.worker]\nagent_id='worker'\n[agents.worker.lifecycle]\nmode='on_demand'\nstop_after_seconds=30\n";
        let path = root.path().join("policy.toml");
        std::fs::write(&path, source).unwrap();
        let runtime = runtime(root.path());
        let active = PolicySource::Active(&runtime);
        let selected = active.policy().unwrap().agent_metadata("worker").unwrap().unwrap();
        std::fs::write(&path, source.replace("seconds=30", "seconds=60")).unwrap();
        assert_eq!(active.agent(&selected).unwrap().lifecycle.unwrap().stop_after_seconds, Some(30));
        assert_eq!(PolicySource::Saved.agent(&selected).unwrap().lifecycle.unwrap().stop_after_seconds, Some(60));
        std::fs::write(&path, "[controls.network]\naction='invalid'\n").unwrap();
        assert!(crate::reload_native_policy(&runtime, None).is_err());
        std::fs::remove_file(&path).unwrap();
        assert_eq!(active.agent(&selected).unwrap().lifecycle.unwrap().stop_after_seconds, Some(30));
        // The script guard uses active metadata and still protects writable homes,
        // including when reached through a symlinked ancestor (such as /var -> /private/var on macOS).
        let symlink_root = tempfile::tempdir().unwrap();
        let aliased = symlink_root.path().join("alias");
        std::os::unix::fs::symlink(root.path(), &aliased).unwrap();
        for (directory, allowed) in [("scripts", true), ("agents/worker/home", false)] {
            use std::os::unix::fs::PermissionsExt;
            let directory_path = root.path().join(directory);
            std::fs::create_dir_all(&directory_path).unwrap();
            let script = directory_path.join("launch");
            std::fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
            for candidate in [script, aliased.join(directory).join("launch")] {
                let result = active.validate_script(&candidate);
                if allowed {
                    result.unwrap();
                } else {
                    assert!(result.unwrap_err().to_string().contains("agent-writable mount"));
                }
            }
        }
        let lock = SetupLock::acquire_in_async(&root.path().join("agents/worker")).await.unwrap();
        let state = runtime.clone();
        let task_root = root.path().to_owned();
        let mut waiting = tokio::spawn(host_platform::in_instance(task_root, async move {
            activate(&selected, "start", None, None, false, &|| Ok(()), None, PolicySource::Active(&state)).await
        }));
        assert!(tokio::time::timeout(Duration::from_millis(30), &mut waiting).await.is_err());
        std::fs::write(&path, source).unwrap();
        crate::apply_native_policy(
            &runtime,
            &source.replace("agent_id='worker'", "agent_id='replacement'"),
            None,
            None,
        )
        .unwrap();
        drop(lock);
        let error = waiting.await.unwrap().unwrap_err().to_string();
        assert!(error.contains("active worker identity changed"), "{error}");
        assert!(retained(root.path(), "worker").unwrap().is_none());
    }).await;
}

#[tokio::test]
async fn admitted_cutoff_survives_policy_removal_but_cannot_stop_a_replacement_run() {
    use std::os::unix::process::ExitStatusExt;

    let root = work_fixture();
    std::fs::create_dir_all(root.path().join("agents/worker")).unwrap();
    host_platform::in_instance(root.path().to_owned(), async {
        let source = "[agents.worker]\nagent_id='worker'\n[agents.worker.lifecycle]\nmode='on_demand'\nstop_after_seconds=30\n";
        let path = root.path().join("policy.toml");
        std::fs::write(&path, source).unwrap();
        let runtime = runtime(root.path());
        let agent = PolicySource::Active(&runtime).policy().unwrap().agent_metadata("worker").unwrap().unwrap();
        let serialized = serde_json::to_value(&agent).unwrap();
        assert_eq!(serialized["id"], "worker");
        assert!(serialized.get("agent_id").is_none());
        let explicit_socket = root.path().join("operator.sock");
        let managed = host_platform::agent_proxy_listener("worker", "10.0.0.2");
        let retained_listener = host_platform::agent_proxy_listener("retained", "10.0.0.3");
        let listeners = format!(
            "[[listeners]]\nagent_id='operator'\nsocket_path='{}'\n[[listeners]]\nagent_id='worker'\nsocket_path='{}'\n[[listeners]]\nagent_id='retained'\nsocket_path='{}'\n",
            explicit_socket.display(), managed.socket_path.display(), retained_listener.socket_path.display()
        );
        std::fs::create_dir_all(root.path().join("agents/retained/config-share")).unwrap();
        let retained_run = json!({"name":"retained","agent_id":"retained","run_id":"11112222333344445555666677778888","state":"running"});
        let retained_context = json!({"agent_id":"retained","generation":"11112222333344445555666677778888","ip":"10.0.0.3"});
        let context_path = root.path().join("agents/retained/config-share/host-launch-context.json");
        // Retain a verified dead backend while exercising the live host command.
        let mut backend = tokio::process::Command::new("/bin/sleep")
            .arg("30").kill_on_drop(true).spawn().unwrap();
        let backend_pid = backend.id().unwrap();
        let backend_token = super::super::process_token(i64::from(backend_pid)).unwrap();
        backend.kill().await.unwrap();
        backend.wait().await.unwrap();
        let run_id = "0123456789abcdef0123456789abcdef";
        for (index, (captured, replacement)) in [
            (None, false), (None, true), (Some(&serialized), false), (Some(&serialized), true),
        ].into_iter().enumerate() {
            // Alternate retained run and launch evidence across the existing cases.
            if captured.is_some() {
                let path = crate::host_runs::path("retained");
                if path.try_exists().unwrap() {
                    std::fs::remove_file(path).unwrap();
                }
                crate::guest_commands::write_json(&context_path, &retained_context).unwrap();
            } else {
                crate::host_runs::save("retained", &retained_run).unwrap();
            }
            std::fs::write(root.path().join("config.toml"), &listeners).unwrap();
            std::fs::write(&path, source).unwrap();
            crate::apply_native_policy(&runtime, source, None, None).unwrap();
            let event = json!({"agent_id":"worker","activation_id":format!("activation-{index}-{replacement}"),"run_id":run_id,
                "configuration_revision":revision(&agent).unwrap(),"stop_by":now()});
            let mut receipt = event.clone();
            receipt["name"] = json!("worker");
            receipt["phase"] = json!("active");
            receipt["configuration"] = serde_json::to_value(&agent.lifecycle).unwrap();
            if let Some(captured) = captured {
                receipt["agent_configuration"] = captured.clone();
            }
            save(&coord_rooms::open(root.path()).unwrap(), "worker", &receipt).unwrap();
            let mut command = tokio::process::Command::new("/bin/sleep")
                .arg("30").kill_on_drop(true).spawn().unwrap();
            let pid = command.id().unwrap();
            crate::guest_commands::write_json(&super::super::launch_path("worker"),
                &json!({"agent_id":"worker","name":"worker","launch_id":"cutoff-command","state":"running",
                    "launcher":{"kind":"foreground"},"pid":pid,
                    "process_token":super::super::process_token(i64::from(pid)).unwrap()})).unwrap();
            let mut current_run = json!({"agent_id":"worker","run_id":run_id,
                "state":"running","backend_pid":backend_pid,"backend_token":backend_token});
            crate::host_runs::save("worker", &current_run).unwrap();
            let lock = SetupLock::acquire_in_async(&root.path().join("agents/worker")).await.unwrap();
            let state = runtime.clone();
            let task_root = root.path().to_owned();
            let mut waiting = tokio::spawn(host_platform::in_instance(task_root.clone(), async move {
                // Use the same retained-receipt consumer as broker delivery.
                let selected = broker::cutoff_agent(&task_root, "worker").unwrap().unwrap();
                mandatory_stop(selected, &event, PolicySource::Active(&state)).await
            }));
            assert!(tokio::time::timeout(Duration::from_millis(30), &mut waiting).await.is_err());
            crate::apply_native_policy(&runtime, "", None, None).unwrap();
            std::fs::remove_file(&path).unwrap();
            if replacement {
                current_run["run_id"] = json!("fedcba9876543210fedcba9876543210");
                crate::host_runs::save("worker", &current_run).unwrap();
            }
            drop(lock);
            let result = waiting.await.unwrap();
            let listeners = crate::native_config::read(&root.path().join("config.toml")).unwrap().listeners;
            assert!(listeners.iter().any(|entry| entry.agent_id == "operator" && entry.socket_path == explicit_socket));
            assert!(listeners.iter().any(|entry| entry.agent_id == "retained" && entry.socket_path == retained_listener.socket_path));
            if captured.is_some() {
                assert_eq!(crate::guest_commands::read_state(&context_path).unwrap().unwrap(), retained_context);
            } else {
                assert_eq!(crate::host_runs::read("retained").unwrap().unwrap(), retained_run);
            }
            let retained = retained(root.path(), "worker").unwrap().unwrap();
            assert!(retained["cutoff_attempted_at"].is_number());
            if replacement {
                let error = result.unwrap_err().to_string();
                assert!(error.contains("cutoff does not identify the current sandbox run"), "{error}");
                assert_eq!(crate::host_runs::read("worker").unwrap().unwrap(), current_run);
                assert!(listeners.iter().any(|entry| entry.agent_id == "worker"));
                assert!(command.try_wait().unwrap().is_none());
                command.kill().await.unwrap();
                command.wait().await.unwrap();
            } else {
                let result = result.unwrap();
                assert_eq!(result["runtime_state"], "stopped");
                assert_eq!(retained["phase"], "stopped");
                assert_eq!(retained["stop_reason"], "mandatory_cutoff");
                assert_eq!(retained["resources_released"], true);
                assert_eq!(listeners.len(), 2, "cutoff removes only the owned listener");
                let run = crate::host_runs::read("worker").unwrap().unwrap();
                assert_eq!(run["run_id"], run_id);
                assert_eq!(run["state"], "stopped");
                let status = tokio::time::timeout(Duration::from_secs(5), command.wait())
                    .await.unwrap().unwrap();
                assert_eq!(status.signal(), Some(libc::SIGTERM));
            }
        }
    }).await;
}

#[test]
fn configured_limits_do_not_become_continuous_defaults() {
    let continuous = configuration(&json!({"mode":"continuous"})).unwrap();
    assert_eq!(cutoff(&continuous, 1000, 2000).unwrap(), None);
    let scheduled = configuration(&json!({"mode":"scheduled","schedule":"0 0 2 * * *",
        "timezone":"Europe/Budapest","window_seconds":14400,"stop_after_seconds":7200}))
    .unwrap();
    assert_eq!(cutoff(&scheduled, 1000, 2000).unwrap(), Some(7_202_000));
    assert!(configuration(&json!({"mode":"scheduled","schedule":"0 0 2 * * *"})).is_err());
    assert!(configuration(&json!({"mode":"on_demand","completion_check":"done"})).is_err());
    assert!(configuration(&json!({"mode":"continuous","host_command":"shutdown"})).is_err());
}

#[test]
fn expired_boundaries_and_overflow_are_explicit() {
    let config =
        configuration(&json!({"mode":"on_demand","stop_by":"2026-11-20T02:00:00Z"})).unwrap();
    assert_eq!(
        cutoff(&config, 0, 0).unwrap(),
        Some(timestamp("2026-11-20T02:00:00Z").unwrap())
    );
    assert!(configuration(&json!({"mode":"continuous","stop_after_seconds":u64::MAX})).is_err());
}

#[test]
fn cutoff_is_exact_and_never_replays_an_uncertain_effect() {
    let event = json!({"activation_id":"activation-a","run_id":"run-a",
        "configuration_revision":"revision-a","stop_by":70000});
    let mut state = event.clone();
    state["phase"] = json!("active");
    assert!(current_cutoff(&state, &event));
    for (key, replacement) in [
        ("activation_id", json!("activation-b")),
        ("run_id", json!("run-b")),
        ("configuration_revision", json!("revision-b")),
        ("stop_by", json!(80000)),
        ("phase", json!("stopped")),
        ("cutoff_attempted_at", json!(60000)),
    ] {
        let mut changed = state.clone();
        changed[key] = replacement;
        assert!(!current_cutoff(&changed, &event), "{key}");
    }
}

pub(super) fn work_fixture() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("data")).unwrap();
    std::fs::create_dir(root.path().join("builtin-services")).unwrap();
    std::fs::write(root.path().join("config.toml"), "").unwrap();
    std::fs::write(root.path().join("data/instance_id"), "sy-lifecycle-proof").unwrap();
    coord_rooms::bootstrap(root.path()).unwrap();
    let conn = coord_rooms::open(root.path()).unwrap();
    conn.execute("INSERT INTO rooms VALUES('rm-work','work',0)", [])
        .unwrap();
    conn.execute("INSERT INTO memberships(room_id,principal_kind,principal_id,permissions,granted_at) VALUES('rm-work','agent','worker','send,receive',1)",[]).unwrap();
    root
}

pub(super) fn change(conn: &mut Connection, input: Value, op: &str) -> Value {
    crate::coord_rooms::work::mutate(
        None,
        conn,
        "work",
        crate::coord_rooms::work::Actor::Agent("worker"),
        serde_json::from_value(input).unwrap(),
        Some(op),
    )
    .unwrap()
}

#[test]
fn self_assignment_delivery_output_and_shutdown_arrivals_retain_canonical_work() {
    use crate::coord_rooms::work::{self, Actor};
    let root = work_fixture();
    let mut conn = coord_rooms::open(root.path()).unwrap();
    let work = change(
        &mut conn,
        json!({"action":"create","title":"Useful follow-up",
        "assignee":{"kind":"agent","id":"worker"}}),
        "create",
    )["work"]
        .clone();
    assert_eq!(work["created_by"], json!({"kind":"agent","id":"worker"}));
    let id = work["work_id"].as_str().unwrap();
    let actions =
        work::actions::read(&mut conn, "work", Actor::Agent("worker"), id, false).unwrap();
    assert_eq!(actions["actions"][0]["kind"], "execute_work");
    let attention:i64=conn.query_row("SELECT count(*) FROM coord_attention_edges WHERE recipient_agent_id='worker' AND object_id=?1",[id],|r|r.get(0)).unwrap();
    assert!(
        attention > 0,
        "self-create must deliver attention to its creator/assignee"
    );
    let mut current = change(
        &mut conn,
        json!({"action":"claim","work_id":id,
        "expected_version":1,"expected_generation":0}),
        "claim",
    )["work"]
        .clone();
    // Reopen the same durable store after an interrupted model turn.
    drop(conn);
    let mut conn = coord_rooms::open(root.path()).unwrap();
    assert_eq!(
        work::read(&mut conn, "work", Actor::Agent("worker"), id).unwrap()["state"],
        "claimed"
    );
    current = change(
        &mut conn,
        json!({"action":"publish_output","work_id":id,
        "expected_version":current["version"],"expected_generation":current["claim_generation"],
        "expected_target_generation":0,"target_ref":"sha256:retained-artifact",
        "execution_outcome":"succeeded","summary":"Useful retained result","evidence_refs":[]}),
        "output",
    )["work"]
        .clone();
    assert_eq!(
        current["state"], "claimed",
        "publication must not complete execution"
    );
    current = change(
        &mut conn,
        json!({"action":"complete","work_id":id,
        "expected_version":current["version"],"expected_generation":current["claim_generation"],
        "short_result":"Result retained"}),
        "complete",
    )["work"]
        .clone();
    assert_eq!(current["state"], "done");
    save(
        &conn,
        "worker",
        &json!({"phase":"closing","completion_room_id":"rm-work"}),
    )
    .unwrap();
    let next = change(
        &mut conn,
        json!({"action":"create","title":"Arrival after closure",
        "assignee":{"kind":"agent","id":"worker"}}),
        "arrival",
    )["work"]
        .clone();
    let next_id = next["work_id"].as_str().unwrap();
    assert_eq!(
        work::actions::read(&mut conn, "work", Actor::Agent("worker"), next_id, false).unwrap()["actions"]
            [0]["kind"],
        "execute_work"
    );
    let claim =
        json!({"action":"claim","work_id":next_id,"expected_version":1,"expected_generation":0});
    assert!(
        work::mutate(
            None,
            &mut conn,
            "work",
            Actor::Agent("worker"),
            serde_json::from_value(claim.clone()).unwrap(),
            Some("closed-claim")
        )
        .unwrap_err()
        .to_string()
        .contains("scope is closed")
    );
    save(
        &conn,
        "worker",
        &json!({"phase":"active","completion_room_id":"rm-work"}),
    )
    .unwrap();
    assert_eq!(
        change(&mut conn, claim, "next-activation-claim")["work"]["state"],
        "claimed"
    );
    assert_eq!(
        work::read(&mut conn, "work", Actor::Agent("worker"), id).unwrap()["target_ref"],
        "sha256:retained-artifact"
    );
}
