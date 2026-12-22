//! Owned operator requests exercise shared statistics owners and read effects.

use crate::{Config, Proxy, Runtime, test_context};
use serde_json::{Value, json};
use std::{path::Path, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UnixStream},
    time::timeout,
};

const WAIT: Duration = Duration::from_secs(5);
pub(super) const TOKEN: &str = "owned-operator-stats-fixture";

pub(super) fn config(directory: &Path) -> Config {
    std::fs::write(directory.join("token"), TOKEN).unwrap();
    std::fs::write(directory.join("policy.json"),
        r#"{"permissions":[{"action":"network:request","resource":"*","effect":"deny"}],"addons":{"test_context":{"target_hosts":["new.invalid"]}}}"#).unwrap();
    serde_json::from_value(json!({
        "listeners":[{"agent_id":"alice","socket_path":directory.join("alice.sock")}],
        "policy_file":directory.join("policy.json"),"data_dir":directory.join("data"),"readiness_file":directory.join("ready"),
        "admin_port":0,"admin_api_token_file":directory.join("token"),
        "audit_log_path":directory.join("audit.jsonl"),
        "flow_store_enabled":false,"flow_store_db_path":directory.join("unused.sqlite3"),
        "circuit_state_file":""
    }))
    .unwrap()
}

fn seed(runtime: &Runtime) {
    for host in ["first.invalid", "second.invalid"] {
        runtime.circuits.force_open(host, 0.).unwrap();
    }
    runtime
        .test_context
        .configure(
            Some(&json!({
                "policy_hash":"owned-prior-config",
                "addons":{"test_context":{"target_hosts":["one.invalid","two.invalid"]}}
            })),
            test_context::Options::default(),
        )
        .unwrap();
    runtime
        .test_context
        .set_declaration(
            &test_context::TrustedIdentity::new("owned-source", "alice").unwrap(),
            test_context::Context::parse("run=stats;agent=alice").unwrap(),
            Some(&json!(1)),
            -1000.,
        )
        .unwrap();
    runtime
        .test_context
        .set_declaration(
            &test_context::TrustedIdentity::new("owned-live-source", "alice").unwrap(),
            test_context::Context::parse("run=live;agent=alice").unwrap(),
            Some(&json!(300)),
            crate::http::declaration_time(),
        )
        .unwrap();
}

pub(super) async fn exchange(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    request: &[u8],
) -> (u16, Vec<u8>) {
    timeout(WAIT, async {
        stream.write_all(request).await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        let split = bytes
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
            .unwrap();
        let head = std::str::from_utf8(&bytes[..split]).unwrap();
        let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
        (status, bytes[split + 4..].to_vec())
    })
    .await
    .unwrap()
}

async fn stats(runtime: &Runtime, authorized: bool) -> (u16, Value) {
    stats_at(runtime, "/stats", authorized).await
}

async fn stats_at(runtime: &Runtime, path: &str, authorized: bool) -> (u16, Value) {
    let auth = if authorized {
        format!("Authorization: Bearer {TOKEN}\r\n")
    } else {
        String::new()
    };
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{auth}\r\n");
    let (status, body) = exchange(
        TcpStream::connect(runtime.admin_address.unwrap())
            .await
            .unwrap(),
        request.as_bytes(),
    )
    .await;
    (status, serde_json::from_slice(&body).unwrap())
}

fn states(runtime: &Runtime) -> Value {
    runtime
        .circuits
        .snapshot(crate::circuit_runtime::now())
        .unwrap()["states"]
        .clone()
}

fn records(directory: &Path) -> Vec<Value> {
    std::fs::read_to_string(directory.join("audit.jsonl"))
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[tokio::test]
async fn authenticated_allocator_stats_use_the_real_process_allocator() {
    let directory = tempfile::tempdir().unwrap();
    let proxy = Proxy::start(config(directory.path())).await.unwrap();
    let runtime = proxy.runtime.read().unwrap().clone();
    let (status, denied) = stats_at(&runtime, "/stats?allocator=true", false).await;
    assert_eq!(status, 401);
    assert!(denied.get("allocator").is_none());
    for path in ["/stats", "/stats?allocator=false"] {
        let (status, report) = stats_at(&runtime, path, true).await;
        assert_eq!(status, 200);
        assert!(report.get("allocator").is_none());
        assert!(report.get("memory-monitor").is_some());
    }
    let before = crate::policy::current_time_ms();
    let (status, report) = stats_at(&runtime, "/stats?allocator=true", true).await;
    assert_eq!(status, 200);
    let allocator = &report["allocator"];
    assert_eq!(allocator["pid"], std::process::id());
    assert!(allocator["sampled_at_unix_ms"].as_f64().unwrap() >= before);
    assert!(allocator["sampled_at_unix_ms"].as_f64().unwrap() <= crate::policy::current_time_ms());
    assert_eq!(allocator["build"]["revision"], crate::build_revision());
    assert_eq!(
        allocator["build"]["profile"],
        env!("SAFEYOLO_BUILD_PROFILE")
    );
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        // SAFETY: this checks the loaded symbol without invoking it.
        let available =
            unsafe { !libc::dlsym(libc::RTLD_DEFAULT, c"mallinfo2".as_ptr()).is_null() };
        assert_eq!(
            allocator["status"],
            if available {
                "available"
            } else {
                "unavailable"
            }
        );
        assert_eq!(allocator["libc"]["name"], "glibc");
        if available {
            for field in ["arena", "uordblks", "fordblks", "hblkhd"] {
                assert!(allocator["bytes"][field].is_u64());
            }
            assert!(allocator["bytes"]["arena"].as_u64().unwrap() > 0);
        } else {
            assert!(allocator["bytes"].is_null());
            assert!(allocator["reason"].as_str().unwrap().contains("mallinfo2"));
        }
        assert_eq!(allocator["rss"]["status"], "available");
        assert!(allocator["rss"]["bytes"].as_u64().unwrap() > 0);
    }
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    {
        assert_eq!(allocator["status"], "unavailable");
        assert!(allocator["bytes"].is_null());
        assert!(allocator["reason"].as_str().is_some());
    }
    assert!(
        allocator["interpretation"]
            .as_str()
            .unwrap()
            .contains("per-thread caches")
    );
    assert!(
        allocator["sampling_cost"]
            .as_str()
            .unwrap()
            .contains("locks arenas")
    );
    println!("allocator diagnostic: {allocator}");
    proxy.shutdown().await;
}

#[tokio::test]
async fn authenticated_stats_share_counters_and_reached_read_effects_across_reload() {
    let directory = tempfile::tempdir().unwrap();
    let mut configuration = config(directory.path());
    let mut proxy = Proxy::start(configuration.clone()).await.unwrap();
    let runtime = proxy.runtime.read().unwrap().clone();
    seed(&runtime);
    let before = states(&runtime);
    assert_eq!(
        runtime.test_context.stats(-1000.).unwrap().declared_active,
        2
    );
    let (status, denied) = stats(&runtime, false).await;
    assert_eq!(status, 401);
    assert!(denied.get("network-guard").is_none());
    assert_eq!(states(&runtime), before);
    assert_eq!(
        runtime.test_context.stats(-1000.).unwrap().declared_active,
        2
    );

    let request = b"GET http://127.0.0.2:1/owned-denial HTTP/1.1\r\nHost: 127.0.0.2:1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let (status, _) = exchange(
        UnixStream::connect(directory.path().join("alice.sock"))
            .await
            .unwrap(),
        request,
    )
    .await;
    assert_eq!(status, 403);
    let evaluations =
        runtime.policy.as_ref().unwrap().engine_stats().unwrap()["evaluations"].clone();
    let (status, first) = stats(&runtime, true).await;
    assert_eq!(status, 200);
    assert_eq!(
        first
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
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
    let (status, _) = exchange(
        TcpStream::connect(runtime.admin_address.unwrap())
            .await
            .unwrap(),
        b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 401);
    let auth_metrics = format!(
        "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n"
    );
    let (status, metrics_bytes) = exchange(
        TcpStream::connect(runtime.admin_address.unwrap())
            .await
            .unwrap(),
        auth_metrics.as_bytes(),
    )
    .await;
    assert_eq!(status, 200);
    let metrics_body = std::str::from_utf8(&metrics_bytes).unwrap();
    assert!(metrics_body.contains("safeyolo_proxy_request_overhead_seconds_count"));
    assert!(metrics_body.contains("safeyolo_upstream_pool_hits_total"));
    assert_eq!(
        first["network-guard"],
        json!({"enabled":true,"checks":1,"allowed":0,"blocked":1,"warned":0,"rate_limited":0})
    );
    assert_eq!(first["test-context"]["target_hosts"], 2);
    assert_eq!(first["test-context"]["declared_active"], 1);
    assert_eq!(
        runtime.test_context.stats(-1000.).unwrap().declared_active,
        1
    );
    assert_eq!(first["circuit-breaker"]["half_opens_total"], 2);
    for host in ["first.invalid", "second.invalid"] {
        assert_eq!(
            first["circuit-breaker"]["domains"][host]["state"],
            "half_open"
        );
    }
    assert_eq!(first["request-logger"]["requests_total"], 1);
    assert_eq!(first["request-logger"]["responses_total"], 0);
    assert_eq!(first["request-logger"]["blocks_total"], 1);
    assert_eq!(
        first["metrics"],
        json!({"requests_total":1,"requests_success":0,"requests_blocked":1,
            "blocks_by_source":{"network-guard":1},"domains_tracked":1})
    );
    assert_eq!(first["flow-recorder"]["skipped"], 1);
    assert_eq!(
        first["policy-engine"]["engine_stats"]["evaluations"],
        evaluations
    );
    assert_eq!(
        runtime.policy.as_ref().unwrap().engine_stats().unwrap()["evaluations"],
        evaluations
    );
    assert!(runtime.audit.wait_for_drain(WAIT).unwrap());
    let initial = records(directory.path());
    let transitions: Vec<_> = initial
        .iter()
        .filter(|row| row["event"] == "ops.circuit_breaker.half_open")
        .collect();
    assert_eq!(transitions.len(), 2);
    for row in transitions {
        assert!(row.get("request_id").is_none() && row.get("agent").is_none());
    }

    configuration.network_guard_enabled = false;
    configuration.circuit_breaker_enabled = false;
    proxy.reload(configuration).await.unwrap();
    let current = proxy.runtime.read().unwrap().clone();
    let (status, second) = stats(&current, true).await;
    assert_eq!(status, 200);
    assert_eq!(second["network-guard"]["enabled"], false);
    assert_eq!(second["network-guard"]["checks"], 1);
    assert_eq!(second["circuit-breaker"]["enabled"], false);
    assert_eq!(second["circuit-breaker"]["half_opens_total"], 2);
    assert_eq!(
        second["test-context"]["target_hosts"], 2,
        "stats must not refresh request-stage targets"
    );
    assert_eq!(second["request-logger"], first["request-logger"]);
    assert_eq!(second["metrics"], first["metrics"]);
    assert!(std::sync::Arc::ptr_eq(&runtime.metrics, &current.metrics));
    assert!(current.audit.wait_for_drain(WAIT).unwrap());
    let after_reload = records(directory.path());
    assert_eq!(after_reload.len(), initial.len() + 1);
    assert_eq!(&after_reload[..initial.len()], initial.as_slice());
    assert_eq!(after_reload.last().unwrap()["event"], "ops.policy_reload");
    proxy.shutdown().await;
    assert!(!directory.path().join("alice.sock").exists());
    assert!(!directory.path().join("ready").exists());
    assert!(
        !std::fs::read_to_string(directory.path().join("audit.jsonl"))
            .unwrap()
            .contains(TOKEN)
    );
    assert!(
        !std::fs::read_to_string(directory.path().join("audit.jsonl"))
            .unwrap()
            .contains(TOKEN)
    );
    for line in std::fs::read_to_string(directory.path().join("audit.jsonl"))
        .unwrap()
        .lines()
    {
        let event: Value = serde_json::from_str(line).unwrap();
        assert_ne!(event["event"], "traffic.egress");
    }
}

#[tokio::test]
async fn circuit_audit_failure_preserves_partial_state_and_later_stats() {
    let directory = tempfile::tempdir().unwrap();
    let proxy = Proxy::start(config(directory.path())).await.unwrap();
    let runtime = proxy.runtime.read().unwrap().clone();
    seed(&runtime);
    assert!(runtime.audit.wait_for_drain(WAIT).unwrap());
    let startup = records(directory.path());
    assert_eq!(startup.len(), 2);
    assert_eq!(startup[0]["event"], "ops.policy_reload");
    assert_eq!(startup[1]["event"], "ops.startup");
    assert_eq!(startup[1]["addon"], "memory-monitor");
    runtime.audit.poison_for_test();
    let (status, report) = stats(&runtime, true).await;
    assert_eq!(status, 200);
    assert!(
        report["circuit-breaker"]["error"]
            .as_str()
            .unwrap()
            .starts_with("RuntimeError:")
    );
    assert_eq!(states(&runtime)["first.invalid"]["state"], "half_open");
    assert_eq!(states(&runtime)["second.invalid"]["state"], "open");
    assert_eq!(report["test-context"]["declared_active"], 1);
    assert_eq!(
        runtime.test_context.stats(-1000.).unwrap().declared_active,
        1
    );
    assert_eq!(
        report["flow-recorder"],
        json!({"recorded":0,"errors":0,"skipped":0})
    );
    assert_eq!(report["request-logger"]["requests_total"], 0);
    assert_eq!(report["network-guard"]["checks"], 0);
    assert_eq!(records(directory.path()), startup);
    proxy.shutdown().await;
    assert!(!directory.path().join("alice.sock").exists());
}

#[tokio::test]
async fn expiring_access_api_renews_a_declaration_and_audits_without_exposing_its_context() {
    let directory = tempfile::tempdir().unwrap();
    let proxy = Proxy::start(config(directory.path())).await.unwrap();
    let runtime = proxy.runtime.read().unwrap().clone();
    seed(&runtime);
    let route = "/admin/expiring-access";
    assert_eq!(stats_at(&runtime, route, false).await.0, 401);
    let (status, snapshot) = stats_at(&runtime, route, true).await;
    assert_eq!(status, 200);
    let items = snapshot["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    let item = &items[0];
    assert_eq!(item["kind"], "test_context");
    assert_eq!(item["agent"], "alice");
    assert!(item.get("context").is_none());
    let body = json!({"id":item["id"],"revision":item["revision"],"add_seconds":60}).to_string();
    let request = format!(
        "POST {route} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let send = || async {
        exchange(
            TcpStream::connect(runtime.admin_address.unwrap())
                .await
                .unwrap(),
            request.as_bytes(),
        )
        .await
    };
    let (status, body) = send().await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let updated: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(updated["extension"]["current"]["id"], item["id"]);
    assert_eq!(updated["extension"]["current"]["revision"], 2);
    assert_eq!(send().await.0, 409);
    let audit = records(directory.path())
        .into_iter()
        .find(|row| row["event"] == "admin.expiring_access_extended")
        .unwrap();
    assert_eq!(audit["details"]["operator"], "operator");
    assert_eq!(audit["details"]["extension"], updated["extension"]);
    assert!(!audit.to_string().contains("run=live"));
    proxy.shutdown().await;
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
        let result = crate::operator_commands::run(Path::new(&config), &args).await;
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
                    "admin_listener::stats_tests::resources_command_entry_reports_measurements_and_read_failures",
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
    let proxy = Proxy::start(configuration).await.unwrap();
    let runtime = proxy.runtime.read().unwrap().clone();
    for measured in [false, true] {
        if measured {
            runtime.proxy_latency.request_overhead.observe_us(1_000);
            runtime.proxy_latency.upstream_ttfb.observe_us(20_000);
            runtime.proxy_latency.record_pool_hit();
            runtime.proxy_latency.record_pool_miss();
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
        assert_eq!(document["proxy_latency"], runtime.proxy_latency.json());
        assert_eq!(document["active_requests"]["count"], 0);
        assert_eq!(document["runtime_id"], runtime.instance_id);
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
