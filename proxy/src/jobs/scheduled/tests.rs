use super::*;
use futures_util::FutureExt;

fn setup() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("data")).unwrap();
    std::fs::write(root.path().join("data/instance_id"), "sy-job-schedule-test").unwrap();
    std::fs::write(root.path().join("config.toml"), "").unwrap();
    std::fs::write(root.path().join("policy.toml"), "").unwrap();
    std::fs::write(
        root.path().join("job.json"),
        serde_json::to_vec(&super::super::tests::spec()).unwrap(),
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
        deliver(root.path(), "report", &config, &mut run, b"first\n", false).await.unwrap();
        assert_eq!(run["result"], result);
        assert_eq!(run["deliveries"][0]["state"], "delivered");
        assert_eq!(run["deliveries"][1]["state"], "skipped");
        assert_eq!(run["deliveries"][2]["state"], "failed");
        assert_eq!(std::fs::read(root.path().join("always.txt")).unwrap(), b"first\n");
        assert!(!root.path().join("failure.txt").exists());
        run["deliveries"] = json!([]);
        deliver(root.path(), "report", &config, &mut run, b"second\n", true).await.unwrap();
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
        let mut run = json!({"name":"report","occurrence":{"sequence":9000},"result":{"outcome":{"kind":"exit","code":0}},"deliveries":[]});
        deliver(root.path(), "report", &deliveries, &mut run, b"DIRECTION target=forged\n", false).await.unwrap();
        assert_eq!(run["deliveries"][0]["state"], "delivered");
        assert_eq!(run["deliveries"][1]["state"], "skipped");
        assert_eq!(run["deliveries"][2]["state"], "failed");
        assert_eq!(run["deliveries"][0]["receipt"]["envelope"]["sender_kind"], "job");
        assert_eq!(run["deliveries"][0]["receipt"]["envelope"]["sender_job_name"], "report");
        run["deliveries"] = json!([]);
        deliver(root.path(), "report", &deliveries, &mut run, b"failed\n", true).await.unwrap();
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
        }))
        .catch_unwind()
        .await;
    coord_rooms::stop(root.path()).await.unwrap();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}
