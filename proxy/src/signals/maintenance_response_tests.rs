//! Controlled transport replies through the real maintenance response and audit owners.
use super::*;
use crate::host_platform::guest_command_test_run::{OwnedRun, install_runtime};
use std::sync::{Arc, RwLock};

#[tokio::test]
async fn maintenance_retains_failure_evidence_without_repeating_the_effect() {
    const TEST: &str = "signals::responses::maintenance_response_tests::maintenance_retains_failure_evidence_without_repeating_the_effect";
    const ENV: &str = "SAFEYOLO_TEST_MAINTENANCE_RESPONSE_ROOT";
    let Some(root) = std::env::var_os(ENV) else {
        // Namespace fixture environment changes stay in this isolated child.
        let root = tempfile::tempdir().unwrap();
        let output = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture"])
            .env(ENV, root.path())
            .output()
            .await
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        return;
    };
    let base = PathBuf::from(root);
    for mode in [
        "nonzero",
        "timeout",
        "truncated",
        "invalid",
        "mismatch",
        "changed",
        "success",
    ] {
        let root = base.join(mode);
        for directory in ["bin", "builtin-services", "services", "data"] {
            fs::create_dir_all(root.join(directory)).unwrap();
        }
        fs::write(
            root.join("data/instance_id"),
            "sy-11111111111111111111111111111111",
        )
        .unwrap();
        let _backend = OwnedRun::start(&root);
        let id = "ag-11111111111111111111111111111111";
        let run_path = root.join("agents/alice/runtime.json");
        let mut run: Value = serde_json::from_slice(&fs::read(&run_path).unwrap()).unwrap();
        run["name"] = json!("alice");
        run["state"] = json!("running");
        run["agent_id"] = json!(id);
        save(&run_path, &run).unwrap();
        save(
            &root.join("agents/alice/config-share/host-launch-context.json"),
            &json!({"agent_id":id,"generation":run["run_id"]}),
        )
        .unwrap();
        fs::write(
            root.join("policy.toml"),
            format!("[agents.alice]\nagent_id='{id}'\n[hosts.'*']\negress='deny'\n"),
        )
        .unwrap();
        fs::write(root.join("config.toml"), "admin_port=0\nflow_store_enabled=false\naudit_log_path='audit.jsonl'\n[[listeners]]\nagent_id='alice'\nsocket_path='alice.sock'\n").unwrap();
        let mut source = super::super::tests::source();
        source.list = None;
        let config: Configuration = serde_json::from_value(json!({"sources":{"test":source},"rules":{"packages":{
            "source":"test","agents":["alice"],"min_severity":7,"authority":"standing",
            "on_stale":"retain","on_inactive":"release","inventory_max_age_seconds":60,
            "guest_inventory":{"interval_seconds":3600,"timeout_seconds":1,"max_output_bytes":65536},
            "response":{"kind":"maintenance","checkpoint_command":"checkpoint","patch_command":"patch",
                "health_command":"health","recover_command":"recover","timeout_seconds":1,"max_output_bytes":512}}}})).unwrap();
        fs::write(root.join("signals.toml"), toml::to_string(&config).unwrap()).unwrap();
        let update = Update {
            source_id: source.source_id.clone(),
            id: "advisories.curl".into(),
            revision: 1,
            observed_at: now() - 1,
            expires_at: now() + 3600,
            withdrawn: false,
            evidence_refs: vec![],
            evidence: Evidence::Advisory {
                distribution: Some("debian:trixie".into()),
                severity: 9.,
                subject: Subject::Package {
                    name: "curl".into(),
                    distribution: "debian:trixie".into(),
                    fixed_version: Some("8.0-2".into()),
                },
            },
        };
        save(
            &accepted_path(&root, "test", &update.id),
            &Accepted {
                source_digest: digest(&source),
                update,
            },
        )
        .unwrap();
        let script = format!(
            r#"#!/bin/sh
case "$3" in
 state) printf '{{"id":"%s","status":"running"}}\n' "$4";;
 exec)
  for argument; do command=$argument; done
  case "$command" in
   *SAFEYOLO_PACKAGES*) printf 'ID=debian\nVERSION_CODENAME=trixie\n\nSAFEYOLO_PACKAGES\ninstalled\tcurl\t8.0-1\nSAFEYOLO_INVENTORY_END\n'; exit 0;;
  esac
  printf 'attempt\n' >> '{root}/attempts'
  printf 'patch diagnostic' >&2
  case '{mode}' in
   nonzero) printf 'patch reached'; exit 7;;
   timeout) printf 'patch started'; exec /bin/sleep 5;;
   truncated) /usr/bin/head -c 1024 /dev/zero | /usr/bin/tr '\000' x; exit 0;;
   invalid) printf 'not-json'; exit 0;;
   mismatch) printf '{{"operation_id":"different","phase":"complete","outcome":"verified"}}'; exit 0;;
   changed) /usr/bin/sed -i 's/timeout_seconds = 1/timeout_seconds = 2/' '{root}/signals.toml';;
  esac
  operation=$(printf '%s' "$command" | /usr/bin/sed -n 's/.*"operation_id":"\([^"]*\)".*/\1/p')
  printf '{{"operation_id":"%s","phase":"complete","outcome":"verified"}}' "$operation";;
 *) exit 2;;
esac
"#,
            root = root.display()
        );
        install_runtime(&root, &script);
        // OwnedRun's nsenter wrapper retains the fixture's mapped credentials.
        unsafe {
            std::env::set_var(
                "PATH",
                format!("{}:/usr/bin:/bin", root.join("bin").display()),
            );
        }
        crate::host_platform::in_instance(root.clone(), async {
            let runtime: RuntimeState = Arc::new(RwLock::new(Arc::new(
                crate::Runtime::new(
                    crate::native_config::read(&root.join("config.toml")).unwrap(),
                    "maintenance-test",
                    None,
                    None,
                )
                .unwrap(),
            )));
            let writer = runtime.read().unwrap().audit.clone();
            guest_inventory::collect_due(&root, &runtime).await.unwrap();
            reconcile(root.clone(), runtime.clone(), Value::Null)
                .await
                .unwrap();
            let response = read(&root, "packages", "alice").unwrap();
            if mode == "success" {
                assert_eq!(response.status, "verified");
                assert_eq!(response.result["receipt"]["outcome"], "verified");
                assert_eq!(response.result["run"]["run_id"], run["run_id"]);
            } else {
                assert_eq!(response.status, "uncertain", "{mode}: {}", response.result);
                let prepared = &response.result["retained"]["prepared"];
                assert_eq!(prepared["run"]["run_id"], run["run_id"], "{mode}");
                assert_eq!(prepared["run"]["agent_id"], id);
                assert_eq!(
                    prepared["request"]["operation_id"],
                    response.result["operation_id"]
                );
                let transport = &prepared["transport"];
                assert_eq!(transport["stderr"], "patch diagnostic");
                assert!(transport["stdout"].as_str().unwrap().len() <= 512);
                match mode {
                    "nonzero" => assert_eq!(transport["exit_code"], 7),
                    "timeout" => assert_eq!(transport["state"], "transport_timeout"),
                    "truncated" => assert_eq!(transport["stdout_truncated"], true),
                    "changed" => assert!(
                        response.result["diagnostic"]
                            .as_str()
                            .unwrap()
                            .contains("changed")
                    ),
                    _ => assert_eq!(transport["state"], "completed"),
                }
                assert!(
                    response.result["next_action"]
                        .as_str()
                        .unwrap()
                        .contains("inspect")
                );
            }
            // Unchanged triggers must retain the result rather than dispatch again.
            if mode != "changed" {
                reconcile(root.clone(), runtime, Value::Null).await.unwrap();
                assert_eq!(
                    fs::read_to_string(root.join("attempts")).unwrap(),
                    "attempt\n"
                );
            }
            assert!(writer.shutdown(Duration::from_secs(5)).unwrap());
            let audit = fs::read_to_string(root.join("audit.jsonl")).unwrap();
            assert!(
                audit
                    .lines()
                    .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                    .any(|event| event["event"] == "ops.signal_response"
                        && event["details"]["response"]["result"] == response.result)
            );
        })
        .await;
    }
}
