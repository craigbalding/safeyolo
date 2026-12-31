use super::*;
use futures_util::FutureExt;

fn setup() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("data")).unwrap();
    std::fs::create_dir(root.path().join("builtin-services")).unwrap();
    std::fs::write(root.path().join("data/instance_id"), "sy-job-schedule-test").unwrap();
    std::fs::write(root.path().join("config.toml"), "").unwrap();
    std::fs::write(root.path().join("policy.toml"), "").unwrap();
    std::fs::write(
        root.path().join("job.json"),
        serde_json::to_vec(&json!({
            "gate_id": "test",
            "argv": ["/bin/true"],
            "timeout_seconds": 5,
            "max_input_bytes": 1024,
            "max_input_entries": 100,
            "retain_bytes": 16
        }))
        .unwrap(),
    )
    .unwrap();
    coord_rooms::bootstrap(root.path()).unwrap();
    root
}

async fn reconcile_saved(root: &Path) -> Result<(), Error> {
    let path = crate::host_agents::policy_path()?;
    reconcile(root, &path, &configurations(&path)?).await
}

fn config() -> Configuration {
    configuration(&json!({"spec":"job.json","schedule":"@every 1s","window_seconds":1})).unwrap()
}

#[tokio::test]
async fn schedule_commands_keep_readable_policy_and_refuse_invalid_writes() {
    crate::operator_output::set_json_requested(true);
    let root = setup();
    let path = root.path().join("policy.toml");
    std::fs::write(&path, "# Operator policy\nbudget = 18446744073709551615\n\n# Job schedules\n[jobs]\nreport = { spec='job.json', schedule='@every 1s', paused=false }\n").unwrap();
    let input = root.path().join("schedule.json");
    std::fs::write(&input, serde_json::to_vec(&config()).unwrap()).unwrap();
    let config_path = root.path().join("config.toml");
    for (operation, paused) in [("configure", false), ("pause", true), ("resume", false)] {
        let mut args = vec![operation.to_owned(), "report".to_owned()];
        if operation == "configure" {
            args.push(input.to_string_lossy().into_owned());
        }
        assert_eq!(command(&config_path, &args).await.unwrap(), 0);
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains("# Operator policy"), "{saved}");
        assert!(saved.contains("# Job schedules"), "{saved}");
        assert!(saved.contains("[jobs.report]"), "{saved}");
        assert!(!saved.contains("report = {"), "{saved}");
        let value = crate::policy::parse_toml_document(&saved).unwrap();
        assert_eq!(value["budget"].as_u64(), Some(u64::MAX));
        assert_eq!(value["jobs"]["report"]["paused"], paused);
    }
    let saved = std::fs::read(&path).unwrap();
    std::fs::write(
        &input,
        r#"{"spec":"job.json","schedule":"@every 1s","window_seconds":0}"#,
    )
    .unwrap();
    assert!(
        command(
            &config_path,
            &[
                "configure".into(),
                "report".into(),
                input.to_string_lossy().into_owned()
            ]
        )
        .await
        .is_err()
    );
    assert_eq!(std::fs::read(&path).unwrap(), saved);
}

fn runtime(root: &Path) -> RuntimeState {
    let config = crate::native_config::read(&root.join("config.toml")).unwrap();
    let coord = crate::coord(&config);
    std::sync::Arc::new(std::sync::RwLock::new(std::sync::Arc::new(
        crate::Runtime::new_with_coord(config, "scheduled-test", None, None, coord).unwrap(),
    )))
}

#[tokio::test]
async fn idle_polls_ignore_saved_jobs_and_lifecycle_until_activation() {
    let root = setup();
    host_platform::in_instance(root.path().to_owned(), async {
        let runtime = runtime(root.path());
        let mut jobs = Follow::default();
        let mut lifecycle = crate::host_lifecycle::scheduled::broker::Follow::default();
        for saved in [
            "[jobs.pending]\nspec='missing.json'\nschedule='@every 1s'\n[agents.worker]\nagent_id='ag-worker'\n[agents.worker.lifecycle]\nmode='scheduled'\nschedule='@every 1s'\n",
            "[controls.network]\naction='invalid'\n",
        ] {
            std::fs::write(root.path().join("policy.toml"), saved).unwrap();
            jobs.poll(runtime.clone()).await.unwrap();
            lifecycle.poll(runtime.clone()).await.unwrap();
            assert!(jobs.task.is_none(), "a saved edit must not start a job consumer");
        }
        assert!(crate::reload_native_policy(&runtime, None).is_err());
        std::fs::remove_file(root.path().join("policy.toml")).unwrap();
        jobs.poll(runtime.clone()).await.unwrap();
        lifecycle.poll(runtime).await.unwrap();
    }).await;
}

#[test]
fn execution_uses_active_schedule_and_still_validates_the_adopted_spec() {
    // Keep the private unoptimized witness's stack local to its test thread.
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(Box::pin(check_active_schedule_and_adopted_spec()))
        })
        .unwrap()
        .join()
        .unwrap();
}

async fn check_active_schedule_and_adopted_spec() {
    let root = setup();
    host_platform::in_instance(root.path().to_owned(), async {
        let source = "[jobs.report]\nspec='job.json'\nschedule='@every 1s'\npaused=true\n";
        let path = root.path().join("policy.toml");
        std::fs::write(&path, source).unwrap();
        let runtime = runtime(root.path());
        let active = crate::active_policy(&runtime)
            .unwrap()
            .scheduled_jobs()
            .unwrap()
            .remove("report")
            .unwrap();
        let (_, revision) = adopted(&path, &active).unwrap();
        std::fs::write(
            &path,
            "[jobs.report]\nspec='not-adopted.json'\nschedule='@every 1s'\n",
        )
        .unwrap();
        let occurrence =
            |sequence| json!({"sequence":sequence,"at":now(),"configuration_revision":revision});
        execute(root.path(), &runtime, "report", occurrence(1))
            .await
            .unwrap();
        let retained = || load(&coord_rooms::open(root.path()).unwrap(), "report").unwrap();
        assert_eq!(retained()["last_skipped"]["reason"], "paused");
        std::fs::write(&path, "[controls.network]\naction='invalid'\n").unwrap();
        assert!(crate::reload_native_policy(&runtime, None).is_err());
        execute(root.path(), &runtime, "report", occurrence(2))
            .await
            .unwrap();
        assert_eq!(retained()["last_skipped"]["reason"], "paused");
        crate::apply_native_policy(
            &runtime,
            &source.replace("paused=true", "paused=false"),
            None,
            None,
        )
        .unwrap();
        execute(root.path(), &runtime, "report", occurrence(3))
            .await
            .unwrap();
        assert_eq!(retained()["last_skipped"]["reason"], "stale_configuration");
        // Adopted artifact validation stays live, independently of policy source.
        std::fs::write(root.path().join("job.json"), "{}").unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(
            execute(root.path(), &runtime, "report", occurrence(4))
                .await
                .is_err()
        );
        let count: i64 = coord_rooms::open(root.path())
            .unwrap()
            .query_row("SELECT count(*) FROM coord_job_runs", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            count, 0,
            "no pending, rejected, paused or stale occurrence executed"
        );
        // Reach admission with the valid adopted artifact and no saved policy.
        // This fixture has no installed boot inputs, so the runner records its
        // setup error after admission without starting a guest.
        std::fs::write(
            root.path().join("job.json"),
            serde_json::to_vec(&json!({
                "gate_id": "test",
                "argv": ["/bin/true"],
                "timeout_seconds": 5,
                "max_input_bytes": 1024,
                "max_input_entries": 100,
                "retain_bytes": 16
            }))
            .unwrap(),
        )
        .unwrap();
        let current = crate::active_policy(&runtime)
            .unwrap()
            .scheduled_jobs()
            .unwrap()
            .remove("report")
            .unwrap();
        let (_, current_revision) = adopted(&path, &current).unwrap();
        let admitted = json!({"sequence":5,"at":now(),"configuration_revision":current_revision});
        execute(root.path(), &runtime, "report", admitted.clone())
            .await
            .unwrap();
        let conn = coord_rooms::open(root.path()).unwrap();
        let encoded: String = conn
            .query_row("SELECT document_json FROM coord_job_runs", [], |r| r.get(0))
            .unwrap();
        let run: Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(run["state"], "completed");
        assert_eq!(run["occurrence"]["sequence"], 5);
        assert!(run["observation_error"].is_string());
        execute(root.path(), &runtime, "report", admitted)
            .await
            .unwrap();
        let count: i64 = conn
            .query_row("SELECT count(*) FROM coord_job_runs", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1, "an admitted occurrence cannot execute twice");
        let unchanged: String = conn
            .query_row("SELECT document_json FROM coord_job_runs", [], |r| r.get(0))
            .unwrap();
        assert_eq!(unchanged, encoded);
    })
    .await;
}

#[test]
fn validates_schedule_and_destination_contract_without_new_job_authority() {
    let valid = json!({"spec":"job.json","schedule":"0 0 6 * * *","timezone":"Europe/Budapest",
        "results":[{"room":"reports","when":"failure"},{"file":"report.txt"}]});
    assert!(configuration(&valid).is_ok());
    for invalid in [
        json!({"spec":"job.json","schedule":"0 0 6 * * *"}),
        json!({"spec":"job.json","schedule":"@every 1s","window_seconds":0}),
        json!({"spec":"job.json","schedule":"@every 1s","results":[{"room":"x","file":"y"}]}),
        json!({"spec":"job.json","schedule":"@every 1s","results":[{"file":"y","when":"success"}]}),
        json!({"spec":"job.json","schedule":"@every 1s","network":true}),
    ] {
        assert!(configuration(&invalid).is_err(), "{invalid}");
    }
    let policy = "[jobs.report]\nspec='job.json'\nschedule='@every 1s'\n";
    let root = setup();
    assert!(
        crate::policy::Policy::native_source(
            policy,
            &root.path().join("policy.toml"),
            None,
            crate::policy::current_time_ms()
        )
        .is_ok()
    );
    assert!(
        crate::policy::Policy::native_source(
            &policy.replace("@every 1s", "0 0 6 * * *"),
            &root.path().join("policy.toml"),
            None,
            crate::policy::current_time_ms()
        )
        .is_err()
    );
}

#[test]
fn policy_apply_preserves_spec_and_output_path_context() {
    let root = setup();
    let source = root.path().join("candidate.toml");
    for results in [
        "results=[{file='output.txt'}]",
        "[[jobs.report.results]]\nfile='output.txt'",
    ] {
        std::fs::write(
            &source,
            format!("[jobs.report]\nspec='job.json'\nschedule='@every 1s'\n{results}\n"),
        )
        .unwrap();
        let saved = crate::policy::Policy::read_native_candidate(&source).unwrap();
        let value = crate::policy::parse_toml_with_timestamps(&saved).unwrap().0;
        assert_eq!(
            value["jobs"]["report"]["spec"],
            root.path().join("job.json").to_str().unwrap()
        );
        assert_eq!(
            value["jobs"]["report"]["results"][0]["file"],
            root.path().join("output.txt").to_str().unwrap()
        );
    }
}

#[tokio::test]
async fn status_reports_saved_configuration_before_coord_has_started() {
    let root = setup();
    std::fs::remove_dir_all(root.path().join("data/coord")).unwrap();
    host_platform::in_instance(root.path().to_owned(), async {
        let observed = status(root.path(), "report", &config()).unwrap();
        assert_eq!(observed["saved_configuration"]["spec"], "job.json");
        assert_eq!(observed["schedule_status"]["state"], "pending");
        assert_eq!(observed["next_occurrence"]["state"], "unknown");
        assert!(observed["last_run"].is_null());
    })
    .await;
}

#[tokio::test]
async fn durable_claim_excludes_duplicates_stale_paused_and_expired_occurrences() {
    let root = setup();
    host_platform::in_instance(root.path().to_owned(), async {
        let config = config();
        let (_, revision) = adopted(&root.path().join("policy.toml"), &config).unwrap();
        let occurrence = |sequence, at, revision: &str| json!({"sequence":sequence,"at":at,"configuration_revision":revision,"next":"later"});
        assert!(claim(root.path(), "report", &config, &revision, &occurrence(10, now(), &revision)).unwrap());
        assert!(!claim(root.path(), "report", &config, &revision, &occurrence(10, now(), &revision)).unwrap());
        assert!(!claim(root.path(), "report", &config, &revision, &occurrence(9, now(), &revision)).unwrap());
        assert!(!claim(root.path(), "report", &config, &revision, &occurrence(11, now(), "retired")).unwrap());
        assert!(!claim(root.path(), "report", &config, &revision, &occurrence(12, now()-2000, &revision)).unwrap());
        let mut paused = config.clone(); paused.paused = true;
        assert!(!claim(root.path(), "report", &paused, &revision, &occurrence(13, now(), &revision)).unwrap());
        interrupted(root.path()).unwrap();
        assert!(!claim(root.path(), "report", &config, &revision, &occurrence(10, now(), &revision)).unwrap());
        let conn = coord_rooms::open(root.path()).unwrap();
        let retained: String = conn.query_row("SELECT document_json FROM coord_job_runs", [], |r| r.get(0)).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&retained).unwrap()["state"], "interrupted");
        assert!(claim(root.path(), "report", &config, &revision, &occurrence(14, now(), &revision)).unwrap());
        assert!(claim(root.path(), "report", &config, &revision, &occurrence(u64::MAX, now(), &revision)).unwrap());
        assert_eq!(status(root.path(), "report", &config).unwrap()["last_run"]["occurrence"]["sequence"], u64::MAX);
        assert!(!claim(root.path(), "report", &config, &revision, &occurrence(u64::MAX, now(), &revision)).unwrap());
    }).await;
}

#[tokio::test]
async fn file_delivery_filters_and_errors_leave_job_evidence_unchanged() {
    let root = setup();
    host_platform::in_instance(root.path().to_owned(), async {
        let config = configuration(&json!({"spec":"job.json","schedule":"@every 1s","results":[
            {"file":"always.txt","when":"always"},{"file":"failure.txt","when":"failure"},
            {"file":"missing-parent/report.txt","when":"always"}]})).unwrap();
        let mut run = json!({"name":"report","occurrence":{"sequence":1},"state":"running", "result":{"outcome":{"kind":"exit","code":0}},"deliveries":[]});
        let result = run["result"].clone();
        deliver(
            root.path(),
            &*crate::coord_support::noop_coord(),
            "report",
            &config,
            &mut run,
            b"first\n",
            false,
        )
        .await
        .unwrap();
        assert_eq!(run["result"], result);
        assert_eq!(run["deliveries"][0]["state"], "delivered");
        assert_eq!(run["deliveries"][1]["state"], "skipped");
        assert_eq!(run["deliveries"][2]["state"], "failed");
        assert_eq!(std::fs::read(root.path().join("always.txt")).unwrap(), b"first\n");
        assert!(!root.path().join("failure.txt").exists());
        run["deliveries"] = json!([]);
        deliver(
            root.path(),
            &*crate::coord_support::noop_coord(),
            "report",
            &config,
            &mut run,
            b"second\n",
            true,
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(root.path().join("always.txt")).unwrap(), b"second\n");
        assert_eq!(std::fs::read(root.path().join("failure.txt")).unwrap(), b"second\n");
    }).await;
}

#[tokio::test]
async fn native_broker_adopts_occurrences_timezone_pause_resume_and_exhaustion() {
    let Some(binary) = std::env::var_os("SAFEYOLO_COORD_NATS_BINARY") else {
        return;
    };
    const CHILD: &str = "SAFEYOLO_SCHEDULE_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        // The Cargo runner keeps the shared workflow fixture out of library
        // tests. Give only this owned broker its own dynamic-port identity.
        let observed = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "jobs::scheduled::tests::native_broker_adopts_occurrences_timezone_pause_resume_and_exhaustion",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("SAFEYOLO_NATS_TEST_INSTANCE", "sy-job-schedule-test")
            .env_remove("SAFEYOLO_COORD_DATA_DIR")
            .output()
            .unwrap();
        assert!(
            observed.status.success(),
            "child status: {}\n{}{}",
            observed.status,
            String::from_utf8_lossy(&observed.stdout),
            String::from_utf8_lossy(&observed.stderr)
        );
        assert!(
            String::from_utf8_lossy(&observed.stdout)
                .contains("scheduled broker assertions reached")
        );
        println!(
            "scheduled broker assertions reached: pending, rejected, active jobs and lifecycle"
        );
        return;
    }
    assert!(std::env::var_os("SAFEYOLO_NATS_TEST_INSTANCE").is_some());
    let root = setup();
    let source = |schedule: &str, paused: bool, zone: Option<&str>| {
        format!(
            "[jobs.report]\nspec='job.json'\nschedule={schedule:?}\npaused={paused}\n{}",
            zone.map_or(String::new(), |z| format!("timezone={z:?}\n"))
        )
    };
    std::fs::write(
        root.path().join("policy.toml"),
        source("@every 1s", false, None),
    )
    .unwrap();
    coord_rooms::start(root.path(), Some(Path::new(&binary)), None, None)
        .await
        .unwrap();
    let result =
        std::panic::AssertUnwindSafe(host_platform::in_instance(root.path().to_owned(), async {
            reconcile_saved(root.path()).await.unwrap();
            let stream = broker::stream(root.path()).await.unwrap();
            let original = stream
                .get_last_raw_message_by_subject(&subject("report"))
                .await
                .unwrap();
            // A stable observation must coexist with another SQLite writer.
            let mut writer = coord_rooms::open(root.path()).unwrap();
            let held = writer.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).unwrap();
            reconcile_saved(root.path()).await.unwrap();
            drop(held);
            assert_eq!(
                stream
                    .get_last_raw_message_by_subject(&subject("report"))
                    .await
                    .unwrap()
                    .sequence,
                original.sequence
            );
            let consumer = stream
                .get_or_create_consumer(
                    "job-test",
                    consumer::pull::Config {
                        durable_name: Some("job-test".into()),
                        filter_subject: "SY_LIFECYCLE.job.event.>".into(),
                        ack_policy: consumer::AckPolicy::Explicit,
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            let mut messages = consumer.messages().await.unwrap();
        coord_rooms::create_room(root.path(), "reports").await.unwrap();
        let deliveries = configuration(&json!({"spec":"job.json","schedule":"@every 1s", "results":[
            {"room":"reports","when":"always"}, {"room":"reports","when":"failure"}, {"room":"missing","when":"always"}]})).unwrap();
        let coord = crate::coord(&crate::native_config::read(&root.path().join("config.toml")).unwrap());
        let mut run = json!({"name":"report","occurrence":{"sequence":9000},"result":{"outcome":{"kind":"exit","code":0}},"deliveries":[]});
        deliver(root.path(), &*coord, "report", &deliveries, &mut run, b"DIRECTION target=forged\n", false).await.unwrap();
        assert_eq!(run["deliveries"][0]["state"], "delivered");
        assert_eq!(run["deliveries"][1]["state"], "skipped");
        assert_eq!(run["deliveries"][2]["state"], "failed");
        assert_eq!(run["deliveries"][0]["receipt"]["envelope"]["sender_kind"], "job");
        assert_eq!(run["deliveries"][0]["receipt"]["envelope"]["sender_job_name"], "report");
        run["deliveries"] = json!([]);
        deliver(root.path(), &*coord, "report", &deliveries, &mut run, b"failed\n", true).await.unwrap();
        assert_eq!(run["deliveries"][1]["state"], "delivered");
            let event = tokio::time::timeout(std::time::Duration::from_secs(5), messages.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(
                event
                    .headers
                    .as_ref()
                    .unwrap()
                    .get("Nats-Scheduler")
                    .unwrap()
                    .as_str(),
                subject("report")
            );
            assert!(
                event
                    .headers
                    .as_ref()
                    .unwrap()
                    .get("Nats-Schedule-Next")
                    .is_some()
            );
            event.ack().await.unwrap();
            std::fs::write(
                root.path().join("policy.toml"),
                source("@every 1s", true, None),
            )
            .unwrap();
            reconcile_saved(root.path()).await.unwrap();
            assert!(
                stream
                    .get_last_raw_message_by_subject(&subject("report"))
                    .await
                    .is_err()
            );
            std::fs::write(
                root.path().join("policy.toml"),
                source("*/2 * * * * *", false, Some("Europe/Budapest")),
            )
            .unwrap();
            reconcile_saved(root.path()).await.unwrap();
            assert_eq!(
                stream
                    .get_last_raw_message_by_subject(&subject("report"))
                    .await
                    .unwrap()
                    .headers
                    .get("Nats-Schedule-Time-Zone")
                    .unwrap()
                    .as_str(),
                "Europe/Budapest"
            );
        let at = (time::OffsetDateTime::now_utc() + time::Duration::seconds(1))
            .format(&time::format_description::well_known::Rfc3339).unwrap();
        std::fs::write(root.path().join("policy.toml"), source(&format!("@at {at}"), false, None)).unwrap();
        reconcile_saved(root.path()).await.unwrap();
        let config = configurations(&root.path().join("policy.toml")).unwrap().remove("report").unwrap();
        let (_, revision) = adopted(&root.path().join("policy.toml"), &config).unwrap();
        loop {
            let message = tokio::time::timeout(std::time::Duration::from_secs(5), messages.next()).await.unwrap().unwrap().unwrap();
            let event: Value = serde_json::from_slice(&message.payload).unwrap();
            message.ack().await.unwrap();
            if event["configuration_revision"] == revision {
                let info = message.info().unwrap();
                let occurrence = json!({"sequence":info.stream_sequence,"at":now(),"configuration_revision":revision,"next":"purge"});
                assert!(claim(root.path(), "report", &config, &revision, &occurrence).unwrap());
                break;
            }
        }
        reconcile_saved(root.path()).await.unwrap();
        assert!(stream.get_last_raw_message_by_subject(&subject("report")).await.is_err());
        assert_eq!(status(root.path(), "report", &config).unwrap()["next_occurrence"]["state"], "no_further_occurrence");
            std::fs::write(
                root.path().join("policy.toml"),
                source("* * * * * *", false, Some("Missing/Zone")),
            )
            .unwrap();
            assert!(reconcile_saved(root.path()).await.is_err());
            assert_eq!(
                load(&coord_rooms::open(root.path()).unwrap(), "report").unwrap()["schedule_status"]
                    ["state"],
                "unavailable"
            );
            let source = "[jobs.report]\nspec='job.json'\nschedule='@at 2099-01-01T00:00:00Z'\npaused=false\n[agents.worker]\nagent_id='ag-worker'\n[agents.worker.lifecycle]\nmode='scheduled'\nschedule='@at 2099-01-01T00:00:00Z'\npaused=false\n";
            let path = root.path().join("policy.toml");
            std::fs::write(&path, source).unwrap();
            let runtime = runtime(root.path());
            let mut jobs = Follow::default();
            let mut lifecycle = crate::host_lifecycle::scheduled::broker::Follow::default();
            jobs.poll(runtime.clone()).await.unwrap();
            lifecycle.poll(runtime.clone()).await.unwrap();
            let worker_subject = "SY_LIFECYCLE.schedule.ag-worker.activation";
            let armed_job = stream.get_last_raw_message_by_subject(&subject("report")).await.unwrap();
            let armed_worker = stream.get_last_raw_message_by_subject(worker_subject).await.unwrap();
            let paused = source.replace("paused=false", "paused=true");
            std::fs::write(&path, &paused).unwrap();
            for reject in [false, true] {
                if reject {
                    std::fs::write(&path, "[controls.network]\naction='invalid'\n").unwrap();
                    assert!(crate::reload_native_policy(&runtime, None).is_err());
                }
                jobs.poll(runtime.clone()).await.unwrap();
                lifecycle.poll(runtime.clone()).await.unwrap();
                assert_eq!(stream.get_last_raw_message_by_subject(&subject("report")).await.unwrap().sequence, armed_job.sequence);
                assert_eq!(stream.get_last_raw_message_by_subject(worker_subject).await.unwrap().sequence, armed_worker.sequence);
            }
            crate::apply_native_policy(&runtime, &paused, None, None).unwrap();
            std::fs::remove_file(&path).unwrap();
            jobs.poll(runtime.clone()).await.unwrap();
            lifecycle.poll(runtime).await.unwrap();
            assert!(stream.get_last_raw_message_by_subject(&subject("report")).await.is_err());
            assert!(stream.get_last_raw_message_by_subject(worker_subject).await.is_err());
            println!("scheduled broker assertions reached: pending, rejected, active jobs and lifecycle");
        }))
        .catch_unwind()
        .await;
    coord_rooms::stop(root.path()).await.unwrap();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}
