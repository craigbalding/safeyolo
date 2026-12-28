//! Integration test exercising the extracted `safeyolo-cli-commands`
//! `resources` command entry point against a live `safeyolo_proxy::Proxy`.

use safeyolo_admin_api::start_proxy;
use std::{path::Path, time::Duration};

use safeyolo_proxy::{Config, Proxy};
use serde_json::{Value, json};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);
const TOKEN: &str = "owned-operator-stats-fixture";

fn config(directory: &Path) -> Config {
    std::fs::write(directory.join("token"), TOKEN).unwrap();
    std::fs::write(
        directory.join("policy.json"),
        r#"{"permissions":[{"action":"network:request","resource":"*","effect":"deny"}],"addons":{"test_context":{"target_hosts":["new.invalid"]}}}"#,
    )
    .unwrap();
    serde_json::from_value(json!({
        "listeners":[{"agent_id":"alice","socket_path":directory.join("alice.sock")}],
        "policy_file":directory.join("policy.json"),
        "data_dir":directory.join("data"),
        "readiness_file":directory.join("ready"),
        "admin_port":0,
        "admin_api_token_file":directory.join("token"),
        "audit_log_path":directory.join("audit.jsonl"),
        "flow_store_enabled":false,
        "flow_store_db_path":directory.join("unused.sqlite3"),
        "circuit_state_file":""
    }))
    .unwrap()
}

#[tokio::test]
async fn resources_command_entry_reports_measurements_and_read_failures() {
    const CONFIG: &str = "SAFEYOLO_TEST_RESOURCES_CONFIG";
    const ARGS: &str = "SAFEYOLO_TEST_RESOURCES_ARGS";
    const BEGIN: &str = "[resources command output]\n";
    const END: &str = "[resources command end]";
    if let Some(config) = std::env::var_os(CONFIG) {
        safeyolo_operator_output::install();
        let args: Vec<String> = serde_json::from_str(&std::env::var(ARGS).unwrap()).unwrap();
        println!("{BEGIN}");
        let result = safeyolo_cli_commands::operator_commands::run(Path::new(&config), &args).await;
        println!("{END}");
        if let Err(error) = result {
            eprintln!("resources command error: {error}");
            std::process::exit(1);
        }
        return;
    }

    async fn command(config: &Path, args: &[&str], success: bool) -> (String, String) {
        // A subprocess captures the production stdout without changing the
        // process-wide descriptors of parallel tests. It calls the same public
        // entry point as the native CLI, not a second command implementation.
        let output = timeout(
            WAIT,
            tokio::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "resources_command_entry_reports_measurements_and_read_failures",
                    "--nocapture",
                ])
                .env(CONFIG, config)
                .env(ARGS, serde_json::to_string(args).unwrap())
                .output(),
        )
        .await
        .unwrap()
        .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        println!(
            "resources entry {args:?}, status {}:\n{stdout}\n{stderr}",
            output.status
        );
        assert_eq!(output.status.success(), success, "{stdout}\n{stderr}");
        let body = stdout
            .split_once(BEGIN)
            .unwrap()
            .1
            .split_once(END)
            .unwrap()
            .0
            .trim()
            .to_owned();
        (body, stderr)
    }

    let directory = tempfile::tempdir().unwrap();
    let configuration = config(directory.path());
    let config_path = directory.path().join("config.toml");
    std::fs::write(
        &config_path,
        "policy_file='policy.toml'\nreadiness_file='ready'\nadmin_api_token_file='token'\nadmin_port=0\n",
    )
    .unwrap();
    let proxy = start_proxy(configuration).await.unwrap();
    let latency = proxy.proxy_latency();
    let instance_id = proxy.instance_id();
    for measured in [false, true] {
        if measured {
            latency.record_request_overhead_us(1_000);
            latency.record_upstream_ttfb_us(20_000);
            latency.record_pool_hit();
            latency.record_pool_miss();
        }
        let (summary, _) = command(&config_path, &["resources"], true).await;
        assert!(summary.contains("Proxy latency: overhead"));
        assert!(summary.contains("upstream TTFB"));
        assert!(summary.contains("in-flight requests=0"));
        assert_eq!(summary.contains("none measured yet"), !measured);
        assert!(summary.contains(if measured { "reuse 50%" } else { "reuse n/a" }));
        let (deep, _) = command(&config_path, &["resources", "--deep"], true).await;
        for label in [
            "Proxy request overhead:",
            "Upstream TTFB:",
            "Proxy response overhead:",
            "TLS handshakes:",
            "Pipeline stages:",
        ] {
            assert!(deep.contains(label), "{deep}");
        }
        let (structured, _) = command(&config_path, &["resources", "--json"], true).await;
        let document: Value = serde_json::from_str(&structured).unwrap();
        assert_eq!(document["proxy_latency"], latency.json());
        assert_eq!(document["active_requests"]["count"], 0);
        assert_eq!(document["runtime_id"], instance_id);
    }
    std::fs::write(directory.path().join("token"), "incorrect-fixture-token").unwrap();
    let (body, error) = command(&config_path, &["resources", "--json"], false).await;
    assert!(body.is_empty());
    assert!(error.contains("401"), "{error}");
    std::fs::write(directory.path().join("token"), TOKEN).unwrap();
    let (body, error) = command(&config_path, &["resources", "unexpected"], false).await;
    assert!(body.is_empty());
    assert!(error.contains("resources"), "{error}");
    proxy.shutdown().await;
    let (body, error) = command(&config_path, &["resources", "--json"], false).await;
    assert!(body.is_empty());
    assert!(error.contains("resources command error:"), "{error}");
}
