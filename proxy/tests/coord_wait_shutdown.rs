//! Native coordination wait ownership at the process shutdown boundary.
//!
//! This is a wire-level witness for one real coordination worker.  A room and
//! receive grant are prepared in the retained SQLite control plane and its
//! JetStream stream is live.  The native agent API starts an attention wait,
//! the operator API stays responsive while that wait is pending, and the
//! supported `Proxy::shutdown` boundary then cancels the request and removes
//! the NATS subscription before returning.
//!
//! The test needs a real SafeYolo NATS fixture.  The command used to produce
//! the retained evidence starts the pinned fixture through the current
//! native CLI; the test does not create a second coordination
//! database or substitute a fake provider.

use rusqlite::Connection;
use safeyolo_http_proxy::start_proxy;
use safeyolo_proxy::{AgentListener, Config};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UnixStream},
    time::{sleep, timeout},
};

const AGENT_TOKEN: &str = "coord-wait-agent-token";
const OPERATOR_TOKEN: &str = "coord-wait-operator-token";

struct Reply {
    status: u16,
    body: Value,
}

fn config(root: &Path) -> Config {
    Config {
        native_product: true,
        ingress_bindings: vec![],
        native_settings: None,
        native_config_dir: None,
        native_config_path: None,
        listeners: vec![AgentListener {
            agent_id: "alice".into(),
            socket_path: root.join("alice.sock"),
            source_id: None,
        }],
        data_dir: Some(root.join("data")),
        policy_file: Some(root.join("policy.toml")),
        gateway_builtin_services_dir: None,
        gateway_services_dir: None,
        network_guard_enabled: true,
        network_guard_block: true,
        network_guard_homoglyph: true,
        credential_guard_block: true,
        circuit_breaker_enabled: true,
        circuit_state_file: None,
        agent_api_enabled: true,
        test_context_block: true,
        test_context_inject_declared: false,
        test_context_declared_ttl: json!(900),
        sse_streaming_enabled: true,
        sse_stream_json: false,
        flow_store_enabled: false,
        flow_store_db_path: root.join("flows.sqlite3"),
        flow_pruner_max: 5000,
        flow_pruner_max_body_bytes: 1024 * 1024 * 1024,
        admin_port: Some(0),
        admin_api_token_file: Some(root.join("admin-token")),
        admin_shield_extra_ports: String::new(),
        readiness_file: root.join("ready.json"),
        reload_id: None,
        audit_log_path: Some(root.join("audit.jsonl")),
        audit_log_request_start: false,
        retired_event_log: Default::default(),
        parent_proxy: None,
        parent_proxy_agents: Vec::new(),
        parent_proxy_hosts: Vec::new(),
        gateway_loopback_endpoints: Vec::new(),
        target_ip_mappings: Vec::new(),
        upstream_ca_file: None,
        tls_ca_file: None,
        ignore_hosts: Vec::new(),
        via_token: Some("coord-wait-test".into()),
        inspection: None,
        collaboration: Default::default(),
        resource_diagnostics: Default::default(),
    }
}

fn request(method: &str, path: &str, token: &str) -> Vec<u8> {
    format!(
        "{method} http://_safeyolo.proxy.internal{path} HTTP/1.1\r\nHost: _safeyolo.proxy.internal\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

fn admin_request(path: &str) -> Vec<u8> {
    format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {OPERATOR_TOKEN}\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

fn parse_reply(bytes: &[u8]) -> Reply {
    let text = String::from_utf8_lossy(bytes);
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse().ok())
        .expect("HTTP status");
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or_default();
    let body = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(body)
            .unwrap_or_else(|error| panic!("JSON body for HTTP {status}: {error}: {body:?}"))
    };
    Reply { status, body }
}

async fn exchange_admin(port: u16, bytes: &[u8]) -> Reply {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(bytes).await.unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .expect("operator response timeout")
        .unwrap();
    parse_reply(&response)
}

async fn wait_for_path(path: &Path) {
    timeout(Duration::from_secs(5), async {
        while !path.exists() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("readiness/socket path must appear");
}

fn monitor_port() -> u16 {
    let root = std::env::var_os("SAFEYOLO_COORD_DATA_DIR")
        .expect("real coord fixture must set SAFEYOLO_COORD_DATA_DIR");
    let endpoints: Value = serde_json::from_slice(
        &fs::read(PathBuf::from(root).join("nats/test-endpoints.json")).unwrap(),
    )
    .unwrap();
    endpoints["monitor_port"].as_u64().unwrap() as u16
}

async fn nats_connz() -> Value {
    let port = monitor_port();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream
        .write_all(b"GET /connz?subs=true HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .expect("NATS connz response timeout")
        .unwrap();
    let body = String::from_utf8_lossy(&response)
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .expect("NATS connz response head")
        .to_owned();
    serde_json::from_str(&body).expect("NATS connz JSON")
}

fn monitor_body(response: &[u8]) -> Vec<u8> {
    let marker = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("monitor response head");
    let head = String::from_utf8_lossy(&response[..marker]);
    let body = &response[marker + 4..];
    if !head.lines().any(|line| {
        line.split_once(':')
            .map(|(name, value)| {
                name.eq_ignore_ascii_case("transfer-encoding")
                    && value.trim().eq_ignore_ascii_case("chunked")
            })
            .unwrap_or(false)
    }) {
        return body.to_vec();
    }

    let mut remaining = body;
    let mut decoded = Vec::new();
    loop {
        let line_end = remaining
            .windows(2)
            .position(|window| window == b"\r\n")
            .expect("chunk length line");
        let length_text = std::str::from_utf8(&remaining[..line_end])
            .expect("chunk length encoding")
            .split(';')
            .next()
            .expect("chunk length value")
            .trim();
        let length = usize::from_str_radix(length_text, 16).expect("chunk length");
        remaining = &remaining[line_end + 2..];
        if length == 0 {
            return decoded;
        }
        assert!(remaining.len() >= length + 2, "complete monitor chunk");
        decoded.extend_from_slice(&remaining[..length]);
        assert_eq!(&remaining[length..length + 2], b"\r\n");
        remaining = &remaining[length + 2..];
    }
}

async fn nats_jsz() -> Value {
    let port = monitor_port();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream
        .write_all(b"GET /jsz?accounts=true&streams=true&consumers=true HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .expect("NATS jsz response timeout")
        .unwrap();
    serde_json::from_slice(&monitor_body(&response))
        .unwrap_or_else(|error| panic!("NATS jsz JSON: {error}; response={response:?}"))
}

fn stream_consumer_count(jsz: &Value, stream_name: &str) -> Option<usize> {
    if let Some(object) = jsz.as_object() {
        if object.get("name").and_then(Value::as_str) == Some(stream_name) {
            return object
                .get("consumer_detail")
                .or_else(|| object.get("consumers"))
                .and_then(Value::as_array)
                .map(Vec::len)
                .or_else(|| {
                    object
                        .get("state")
                        .and_then(|state| state.get("consumer_count"))
                        .and_then(Value::as_u64)
                        .map(|count| count as usize)
                });
        }
        return object
            .values()
            .find_map(|value| stream_consumer_count(value, stream_name));
    }
    jsz.as_array().and_then(|values| {
        values
            .iter()
            .find_map(|value| stream_consumer_count(value, stream_name))
    })
}

fn connection_subscription_count(connz: &Value, subject: &str) -> usize {
    connz["connections"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|connection| connection["subscriptions_list"].as_array())
        .map(|subscriptions| {
            subscriptions
                .iter()
                .filter(|value| value.as_str() == Some(subject))
                .count()
        })
        .sum()
}

fn write_fixture(root: &Path) {
    fs::create_dir_all(root.join("data")).unwrap();
    fs::write(root.join("data/agent_token"), AGENT_TOKEN).unwrap();
    fs::write(root.join("admin-token"), OPERATOR_TOKEN).unwrap();
    // Coord resolves the principal from the active native policy. The generic
    // policy loader does not retain this identity. The room grant and room id
    // are read from the retained fixture DB.
    fs::write(
        root.join("policy.toml"),
        "[agents.alice]\nagent_id = 'ag-alice'\n",
    )
    .unwrap();
}

fn file_lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn assert_wait_pending(socket: &UnixStream) {
    let mut response = [0; 4096];
    match socket.try_read(&mut response) {
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
        Ok(0) => panic!("Coord wait closed before shutdown"),
        Ok(length) => panic!(
            "Coord wait returned before shutdown: {}",
            String::from_utf8_lossy(&response[..length])
        ),
        Err(error) => panic!("Coord wait failed before shutdown: {error}"),
    }
}

fn assert_wait_shutdown_audit(
    before: &[String],
    after: &[String],
    instance_id: &str,
    request_bytes: usize,
    expected_path: &str,
) -> Value {
    assert!(
        after.starts_with(before),
        "owner drain must preserve prior records"
    );
    let prior: Vec<_> = before
        .iter()
        .map(|line| safeyolo_proxy::audit::parse_record(line).unwrap())
        .collect();
    let opened: Vec<_> = prior
        .iter()
        .filter(|row| {
            row["event"] == "network.connection"
                && row["details"]["runtime_id"] == instance_id
                && row["details"]["state"] == "open"
        })
        .collect();
    assert_eq!(opened.len(), 1, "one held ingress connection");
    let open = opened[0];
    assert_eq!(open["agent"], "alice");
    assert_eq!(open["details"]["instance_id"], instance_id);
    assert_eq!(open["details"]["leg"], "client_to_proxy");
    assert_eq!(open["details"]["transport"], "unix");
    assert_eq!(
        open["details"]["attribution"]["trusted_transport_identity"],
        "alice"
    );
    let delta: Vec<_> = after[before.len()..]
        .iter()
        .map(|line| safeyolo_proxy::audit::parse_record(line).unwrap())
        .collect();
    assert_eq!(
        delta
            .iter()
            .map(|row| row["event"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["traffic.flow", "network.connection"],
        "owner drain must emit only the held flow and connection terminal, with no fabricated agent.api_response: {delta:?}"
    );
    let flow = &delta[0];
    let terminal = &delta[1];
    assert_eq!(flow["agent"], open["agent"]);
    assert!(flow["request_id"].as_str().is_some_and(|id| !id.is_empty()));
    let flow_ms = flow["details"]["ms"]
        .as_f64()
        .expect("held flow must record elapsed ms");
    assert!(flow_ms.is_finite() && flow_ms >= 0.0);
    assert_eq!(
        flow["details"],
        json!({
            "client_connection_id": open["details"]["connection_id"],
            "server_connection_id": null,
            "connect_request_id": null,
            "route": null,
            "prepared_status": null,
            "upstream_status": null,
            "first_failure": null,
            "ms": flow["details"]["ms"],
            "method": "GET",
            "path": expected_path,
            "instance_id": instance_id,
            "runtime_id": instance_id,
            "attribution": open["details"]["attribution"],
        })
    );
    assert_eq!(terminal["agent"], open["agent"]);
    assert!(terminal["details"]["ended_at"].is_string());
    let mut expected_terminal = open["details"].clone();
    expected_terminal["state"] = json!("closed");
    expected_terminal["error"] = Value::Null;
    expected_terminal["ended_at"] = terminal["details"]["ended_at"].clone();
    let progress = &terminal["details"]["socket_progress"];
    let last_read_ms = progress["last_read_ms"]
        .as_u64()
        .expect("the held request must have been read");
    let elapsed_ms = progress["elapsed_ms"]
        .as_u64()
        .expect("closed socket must record elapsed time");
    assert!(last_read_ms <= elapsed_ms);
    expected_terminal["socket_progress"] = json!({
        "read_bytes": request_bytes,
        "written_bytes": 0,
        "last_read_ms": last_read_ms,
        "last_write_ms": null,
        "read_eof_ms": null,
        "write_shutdown_ms": null,
        "elapsed_ms": elapsed_ms,
    });
    assert_eq!(terminal["details"], expected_terminal);
    json!({
        "prior_records_unchanged": after.starts_with(before),
        "added_events": [flow["event"], terminal["event"]],
        "connection_id": open["details"]["connection_id"],
        "request_id": flow["request_id"],
        "terminal_state": terminal["details"]["state"],
        "terminal_error": terminal["details"]["error"],
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_attention_wait_is_reclaimed_by_proxy_shutdown() {
    assert!(
        std::env::var_os("SAFEYOLO_NATS_TEST_INSTANCE").is_some(),
        "set SAFEYOLO_NATS_TEST_INSTANCE for the real NATS fixture"
    );
    let fixture_root = PathBuf::from(
        std::env::var_os("SAFEYOLO_COORD_DATA_DIR")
            .expect("real coord fixture must set SAFEYOLO_COORD_DATA_DIR"),
    );
    let fixture: Value =
        serde_json::from_slice(&fs::read(fixture_root.join("fixture.json")).unwrap()).unwrap();
    assert!(fixture["room_id"].as_str().unwrap().starts_with("rm-"));
    let backing = Connection::open(fixture_root.join("v0.db")).unwrap();
    let (room_id, permissions): (String, String) = backing
        .query_row(
            "SELECT r.room_id, m.permissions
             FROM rooms AS r
             JOIN memberships AS m ON m.room_id = r.room_id
             WHERE r.name = 'coord-shutdown-room'
               AND m.principal_kind = 'agent'
               AND m.principal_id = 'ag-alice'
               AND m.revoked_at IS NULL
             ORDER BY m.granted_at DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(Some(room_id.as_str()), fixture["room_id"].as_str());
    assert!(
        permissions
            .split(',')
            .any(|permission| permission == "receive")
    );

    let root = TempDir::new().unwrap();
    write_fixture(root.path());
    let config = config(root.path());
    let proxy = start_proxy(config.clone()).await.unwrap();
    wait_for_path(&config.listeners[0].socket_path).await;
    wait_for_path(&config.readiness_file).await;
    let readiness: Value =
        serde_json::from_slice(&fs::read(&config.readiness_file).unwrap()).unwrap();
    let admin_port = readiness["admin_port"].as_u64().unwrap() as u16;
    let instance_id = readiness["instance_id"].as_str().unwrap().to_owned();

    // Keep the request's stream open. The route has already authenticated the
    // configured listener identity, read the durable room grant, and entered
    // its real attention subscription when this observation is captured.
    let mut wait_socket = UnixStream::connect(&config.listeners[0].socket_path)
        .await
        .unwrap();
    let wait_request = request(
        "GET",
        "/api/coord/attention/wait?since=0&limit=1&timeout=300",
        AGENT_TOKEN,
    );
    wait_socket.write_all(&wait_request).await.unwrap();
    let nats_subscription_subject = "coord.attention.ag-alice";
    let mut connz_before = Value::Null;
    let mut subscriptions_before = 0;
    for _ in 0..50 {
        connz_before = nats_connz().await;
        subscriptions_before =
            connection_subscription_count(&connz_before, nats_subscription_subject);
        if subscriptions_before >= 1 {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert_wait_pending(&wait_socket);
    assert!(
        subscriptions_before >= 1,
        "native attention wait must create a live NATS subscription: {connz_before}"
    );

    // The unrelated native operator path remains responsive while the wait is
    // held. This is a concrete process-level check, not an internal counter.
    let admin_response = exchange_admin(admin_port, &admin_request("/stats")).await;
    assert_eq!(admin_response.status, 200);
    assert!(admin_response.body.is_object());
    let admin_identity =
        exchange_admin(admin_port, &admin_request("/admin/runtime-identity")).await;
    assert_eq!(admin_identity.status, 200);
    assert_eq!(admin_identity.body["instance_id"], instance_id);

    // Owner drain emits the held flow and ingress terminal before the audit
    // writer stops. A canceled wait must not fabricate an API response.
    let audit_before_first_shutdown = file_lines(config.audit_log_path.as_ref().unwrap());

    let started = tokio::time::Instant::now();
    proxy.shutdown().await;
    let shutdown_elapsed_ms = started.elapsed().as_millis();

    // The process-owned cleanup has completed before Proxy::shutdown returns.
    // The NATS client itself remains available for the external fixture, so
    // connz gives an independent observation of the subscription disappearing.
    let mut subscriptions_after = usize::MAX;
    for _ in 0..50 {
        let connz_after = nats_connz().await;
        subscriptions_after =
            connection_subscription_count(&connz_after, nats_subscription_subject);
        if subscriptions_after == 0 {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        subscriptions_after, 0,
        "wait subscription must be reclaimed"
    );
    assert!(!config.readiness_file.exists());
    assert!(!config.listeners[0].socket_path.exists());
    let mut wait_bytes = Vec::new();
    timeout(
        Duration::from_secs(2),
        wait_socket.read_to_end(&mut wait_bytes),
    )
    .await
    .expect("shutdown must close the held wait connection")
    .unwrap();
    assert!(
        wait_bytes.is_empty(),
        "shutdown must close, not fabricate a wait result"
    );
    assert!(
        TcpStream::connect(("127.0.0.1", admin_port)).await.is_err(),
        "admin listener must close at shutdown"
    );
    let audit_after_first_shutdown = file_lines(config.audit_log_path.as_ref().unwrap());
    let first_shutdown_audit = assert_wait_shutdown_audit(
        &audit_before_first_shutdown,
        &audit_after_first_shutdown,
        &instance_id,
        wait_request.len(),
        "/api/coord/attention/wait",
    );

    // Reopen the exact same state and socket paths. The new process must have
    // a fresh identity and must be able to admit the same real wait again.
    let restarted = start_proxy(config.clone()).await.unwrap();
    wait_for_path(&config.listeners[0].socket_path).await;
    wait_for_path(&config.readiness_file).await;
    let restarted_readiness: Value =
        serde_json::from_slice(&fs::read(&config.readiness_file).unwrap()).unwrap();
    let restarted_admin_port = restarted_readiness["admin_port"].as_u64().unwrap() as u16;
    let restarted_instance_id = restarted_readiness["instance_id"].as_str().unwrap();
    assert_ne!(restarted_instance_id, instance_id);
    let restarted_stats = exchange_admin(restarted_admin_port, &admin_request("/stats")).await;
    assert_eq!(restarted_stats.status, 200);

    let mut restarted_wait_socket = UnixStream::connect(&config.listeners[0].socket_path)
        .await
        .unwrap();
    restarted_wait_socket
        .write_all(&wait_request)
        .await
        .unwrap();
    let mut restarted_subscriptions_before = 0;
    for _ in 0..50 {
        restarted_subscriptions_before =
            connection_subscription_count(&nats_connz().await, nats_subscription_subject);
        if restarted_subscriptions_before >= 1 {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert_wait_pending(&restarted_wait_socket);
    assert!(
        restarted_subscriptions_before >= 1,
        "restarted attention wait must create a live NATS subscription"
    );
    let audit_before_second_shutdown = file_lines(config.audit_log_path.as_ref().unwrap());
    restarted.shutdown().await;

    let mut restarted_subscriptions_after = usize::MAX;
    for _ in 0..50 {
        restarted_subscriptions_after =
            connection_subscription_count(&nats_connz().await, nats_subscription_subject);
        if restarted_subscriptions_after == 0 {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(restarted_subscriptions_after, 0);
    assert!(!config.readiness_file.exists());
    assert!(!config.listeners[0].socket_path.exists());
    let mut restarted_wait_bytes = Vec::new();
    timeout(
        Duration::from_secs(2),
        restarted_wait_socket.read_to_end(&mut restarted_wait_bytes),
    )
    .await
    .expect("restarted shutdown must close the held wait connection")
    .unwrap();
    assert!(restarted_wait_bytes.is_empty());
    assert!(
        TcpStream::connect(("127.0.0.1", restarted_admin_port))
            .await
            .is_err(),
        "restarted admin listener must close at shutdown"
    );
    let audit_after_second_shutdown = file_lines(config.audit_log_path.as_ref().unwrap());
    let second_shutdown_audit = assert_wait_shutdown_audit(
        &audit_before_second_shutdown,
        &audit_after_second_shutdown,
        restarted_instance_id,
        wait_request.len(),
        "/api/coord/attention/wait",
    );

    let evidence = json!({
        "workflow": "native-coordination-attention-wait-shutdown-restart",
        "candidate": std::env::var("SAFEYOLO_CANDIDATE_COMMIT").unwrap_or_else(|_| "unknown".into()),
        "room_id": fixture["room_id"],
        "backing_membership": {"principal_id":"ag-alice", "permissions":permissions},
        "agent_identity": "ag-alice resolved from configured Unix listener + policy",
        "origin_instance_id": instance_id,
        "nats_subscription_subject": nats_subscription_subject,
        "subscriptions_before": subscriptions_before,
        "subscriptions_after": subscriptions_after,
        "admin_status_while_wait": admin_response.status,
        "admin_runtime_identity_status": admin_identity.status,
        "shutdown_elapsed_ms": shutdown_elapsed_ms,
        "readiness_removed": !config.readiness_file.exists(),
        "agent_socket_removed": !config.listeners[0].socket_path.exists(),
        "restart": {
            "same_state_and_socket_paths": true,
            "instance_id_distinct": restarted_instance_id != instance_id,
            "instance_id": restarted_instance_id,
            "admin_status": restarted_stats.status,
            "subscriptions_before": restarted_subscriptions_before,
            "subscriptions_after": restarted_subscriptions_after,
            "readiness_removed": !config.readiness_file.exists(),
            "agent_socket_removed": !config.listeners[0].socket_path.exists(),
            "shutdown_audit": second_shutdown_audit,
        },
        "first_shutdown": {
            "shutdown_audit": first_shutdown_audit,
        },
        "remaining_scope": [
            "other #626/#628/#629 standalone workers",
            "full producer/protocol matrix",
            "abrupt termination and blocked I/O",
        ],
    });
    println!("coord-wait-634 observation: {evidence}");
    if let Some(path) = std::env::var_os("SAFEYOLO_COORD_WAIT_EVIDENCE") {
        fs::write(path, serde_json::to_vec_pretty(&evidence).unwrap()).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_room_wait_consumer_is_reclaimed_by_proxy_shutdown() {
    assert!(
        std::env::var_os("SAFEYOLO_NATS_TEST_INSTANCE").is_some(),
        "set SAFEYOLO_NATS_TEST_INSTANCE for the real NATS fixture"
    );
    let fixture_root = PathBuf::from(
        std::env::var_os("SAFEYOLO_COORD_DATA_DIR")
            .expect("real coord fixture must set SAFEYOLO_COORD_DATA_DIR"),
    );
    let fixture: Value =
        serde_json::from_slice(&fs::read(fixture_root.join("fixture.json")).unwrap()).unwrap();
    let backing = Connection::open(fixture_root.join("v0.db")).unwrap();
    let (room_id, permissions): (String, String) = backing
        .query_row(
            "SELECT r.room_id, m.permissions
             FROM rooms AS r
             JOIN memberships AS m ON m.room_id = r.room_id
             WHERE r.name = 'coord-shutdown-room'
               AND m.principal_kind = 'agent'
               AND m.principal_id = 'ag-alice'
               AND m.revoked_at IS NULL
             ORDER BY m.granted_at DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(Some(room_id.as_str()), fixture["room_id"].as_str());
    assert!(
        permissions
            .split(',')
            .any(|permission| permission == "receive")
    );
    let stream_name = format!("ROOM_{room_id}");

    let root = TempDir::new().unwrap();
    write_fixture(root.path());
    let config = config(root.path());
    let proxy = start_proxy(config.clone()).await.unwrap();
    wait_for_path(&config.listeners[0].socket_path).await;
    wait_for_path(&config.readiness_file).await;
    let readiness: Value =
        serde_json::from_slice(&fs::read(&config.readiness_file).unwrap()).unwrap();
    let admin_port = readiness["admin_port"].as_u64().unwrap() as u16;
    let instance_id = readiness["instance_id"].as_str().unwrap().to_owned();

    let baseline = stream_consumer_count(&nats_jsz().await, &stream_name)
        .expect("NATS monitor must expose the room stream consumer list");
    assert_eq!(
        baseline, 0,
        "room wait must start without a leaked consumer"
    );

    // Hold a real room wait after it has created its JetStream pull consumer.
    // Dropping the HTTP request cannot itself be the cleanup proof: the
    // ConsumerCleanup guard must hand deletion to the process owner.
    let mut wait_socket = UnixStream::connect(&config.listeners[0].socket_path)
        .await
        .unwrap();
    let wait_request = request(
        "GET",
        "/api/coord/rooms/coord-shutdown-room/wait?since=0&limit=1&timeout=300",
        AGENT_TOKEN,
    );
    wait_socket.write_all(&wait_request).await.unwrap();
    let mut consumers_before = 0;
    for _ in 0..50 {
        consumers_before = stream_consumer_count(&nats_jsz().await, &stream_name)
            .expect("room stream must remain visible while the wait is held");
        if consumers_before >= 1 {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert_wait_pending(&wait_socket);
    assert_eq!(
        consumers_before, 1,
        "one process-owned wait consumer is expected"
    );

    let admin_response = exchange_admin(admin_port, &admin_request("/stats")).await;
    assert_eq!(admin_response.status, 200);
    let admin_identity =
        exchange_admin(admin_port, &admin_request("/admin/runtime-identity")).await;
    assert_eq!(admin_identity.status, 200);
    assert_eq!(admin_identity.body["instance_id"], instance_id);
    let audit_before = file_lines(config.audit_log_path.as_ref().unwrap());

    proxy.shutdown().await;

    let mut consumers_after = usize::MAX;
    for _ in 0..50 {
        consumers_after = stream_consumer_count(&nats_jsz().await, &stream_name)
            .expect("room stream must remain visible for cleanup observation");
        if consumers_after == 0 {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        consumers_after, 0,
        "owner drain must delete the held room consumer"
    );
    assert!(!config.readiness_file.exists());
    assert!(!config.listeners[0].socket_path.exists());
    let mut wait_bytes = Vec::new();
    timeout(
        Duration::from_secs(2),
        wait_socket.read_to_end(&mut wait_bytes),
    )
    .await
    .expect("shutdown must close the held room wait connection")
    .unwrap();
    assert!(
        wait_bytes.is_empty(),
        "shutdown must not fabricate a wait result"
    );
    assert!(TcpStream::connect(("127.0.0.1", admin_port)).await.is_err());
    let audit_after = file_lines(config.audit_log_path.as_ref().unwrap());
    let first_shutdown_audit = assert_wait_shutdown_audit(
        &audit_before,
        &audit_after,
        &instance_id,
        wait_request.len(),
        "/api/coord/rooms/coord-shutdown-room/wait",
    );

    // Repeat the same owner boundary on the same state/socket paths. This
    // catches stale consumer state and verifies a second process can admit the
    // worker after the first process has drained it.
    let restarted = start_proxy(config.clone()).await.unwrap();
    wait_for_path(&config.listeners[0].socket_path).await;
    wait_for_path(&config.readiness_file).await;
    let restarted_readiness: Value =
        serde_json::from_slice(&fs::read(&config.readiness_file).unwrap()).unwrap();
    let restarted_admin_port = restarted_readiness["admin_port"].as_u64().unwrap() as u16;
    let restarted_instance_id = restarted_readiness["instance_id"].as_str().unwrap();
    assert_ne!(restarted_instance_id, instance_id);
    assert_eq!(
        exchange_admin(restarted_admin_port, &admin_request("/stats"))
            .await
            .status,
        200
    );
    let mut restarted_wait_socket = UnixStream::connect(&config.listeners[0].socket_path)
        .await
        .unwrap();
    restarted_wait_socket
        .write_all(&wait_request)
        .await
        .unwrap();
    let mut restarted_consumers_before = 0;
    for _ in 0..50 {
        restarted_consumers_before = stream_consumer_count(&nats_jsz().await, &stream_name)
            .expect("restarted room stream must expose consumers");
        if restarted_consumers_before >= 1 {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert_wait_pending(&restarted_wait_socket);
    assert_eq!(restarted_consumers_before, 1);
    let restarted_audit_before = file_lines(config.audit_log_path.as_ref().unwrap());
    restarted.shutdown().await;

    let mut restarted_consumers_after = usize::MAX;
    for _ in 0..50 {
        restarted_consumers_after = stream_consumer_count(&nats_jsz().await, &stream_name)
            .expect("restarted room stream must remain visible for cleanup observation");
        if restarted_consumers_after == 0 {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(restarted_consumers_after, 0);
    assert!(!config.readiness_file.exists());
    assert!(!config.listeners[0].socket_path.exists());
    let mut restarted_wait_bytes = Vec::new();
    timeout(
        Duration::from_secs(2),
        restarted_wait_socket.read_to_end(&mut restarted_wait_bytes),
    )
    .await
    .expect("restarted shutdown must close the held room wait connection")
    .unwrap();
    assert!(restarted_wait_bytes.is_empty());
    assert!(
        TcpStream::connect(("127.0.0.1", restarted_admin_port))
            .await
            .is_err()
    );
    let restarted_audit_after = file_lines(config.audit_log_path.as_ref().unwrap());
    let second_shutdown_audit = assert_wait_shutdown_audit(
        &restarted_audit_before,
        &restarted_audit_after,
        restarted_instance_id,
        wait_request.len(),
        "/api/coord/rooms/coord-shutdown-room/wait",
    );

    let evidence = json!({
        "workflow": "native-coordination-room-wait-consumer-shutdown-restart",
        "candidate": std::env::var("SAFEYOLO_CANDIDATE_COMMIT").unwrap_or_else(|_| "unknown".into()),
        "room_id": room_id,
        "stream": stream_name,
        "agent_identity": "ag-alice resolved from configured Unix listener + policy",
        "first_process": {
            "instance_id": instance_id,
            "consumer_count_before_shutdown": consumers_before,
            "consumer_count_after_shutdown": consumers_after,
            "readiness_removed": !config.readiness_file.exists(),
            "agent_socket_removed": !config.listeners[0].socket_path.exists(),
            "shutdown_audit": first_shutdown_audit,
        },
        "restart": {
            "same_state_and_socket_paths": true,
            "instance_id_distinct": restarted_instance_id != instance_id,
            "instance_id": restarted_instance_id,
            "consumer_count_before_shutdown": restarted_consumers_before,
            "consumer_count_after_shutdown": restarted_consumers_after,
            "readiness_removed": !config.readiness_file.exists(),
            "agent_socket_removed": !config.listeners[0].socket_path.exists(),
            "shutdown_audit": second_shutdown_audit,
        },
        "remaining_scope": [
            "shared OAuth refresh owner shutdown",
            "other #626/#628/#629 standalone workers",
            "abrupt termination and blocked I/O",
        ],
    });
    println!("coord-room-wait-634 observation: {evidence}");
    if let Some(path) = std::env::var_os("SAFEYOLO_COORD_ROOM_WAIT_EVIDENCE") {
        fs::write(path, serde_json::to_vec_pretty(&evidence).unwrap()).unwrap();
    }
}
