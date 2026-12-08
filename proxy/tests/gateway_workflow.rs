use safeyolo_proxy::{
    AgentListener, Config, Proxy,
    credentials::{Credential, Secret, Vault},
};
use serde_json::{Value, json};
use std::{
    path::Path,
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UnixStream},
    sync::{Notify, mpsc, oneshot},
};
use tokio_rustls::{TlsAcceptor, rustls};

mod test_owned_endpoint;

const PASS: &str = "synthetic-vault-passphrase";
static ACTIVITY_EVIDENCE_SEQUENCE: AtomicUsize = AtomicUsize::new(0);
fn initial_policy(origin_port: u16, native_product: bool) -> String {
    let credential_controls = if native_product {
        r#"
[controls.credentials]
enabled = true
detection_level = "none"
use_default_credential_rules = false
standard_auth_headers = []

[controls.credentials.entropy]
min_length = 1000
"#
    } else {
        r#"
[addons.credential_guard]
enabled = true
detection_level = "none"

[addons.credential_guard.settings]
use_default_credential_rules = false
standard_auth_headers = []

[addons.credential_guard.settings.entropy]
min_length = 1000
"#
    };
    format!(
        r#"
[hosts."127.0.0.1"]
service = "simple"

[hosts."127.0.0.1:{origin_port}"]
egress = "allow"

[hosts."*"]
egress = "deny"

[agents.alice]
agent_id = "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[agents.bob]
agent_id = "ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

{credential_controls}
"#
    )
}

fn detected_credential_policy(origin_port: u16) -> String {
    initial_policy(origin_port, true)
        .replace(
            "detection_level = \"none\"",
            "detection_level = \"standard\"",
        )
        .replace(
            "standard_auth_headers = []",
            "standard_auth_headers = [\"authorization\", \"x-api-key\"]",
        )
        .replace(
            "use_default_credential_rules = false",
            "use_default_credential_rules = true",
        )
        .replace(
            "service = \"simple\"",
            "service = \"simple\"\nunknown_creds = \"prompt\"",
        )
}

fn refreshed_credential_policy(origin_port: u16, credential_type: &str) -> String {
    let mut source = detected_credential_policy(origin_port);
    source.push_str(&format!(
        r#"
[[hosts."127.0.0.1".rules]]
action = "credential:use"
resource = "127.0.0.1/*"
effect = "deny"
condition = {{ credential = "{credential_type}:*" }}

[[hosts."127.0.0.1".rules]]
action = "credential:use"
resource = "127.0.0.1/*"
effect = "budget"
budget = 1
condition = {{ credential = "unrelated:*" }}

[credential.unrelated]
match = ["unrelated-[a-z]+"]
headers = ["x-api-key"]
allowed_hosts = ["127.0.0.1"]
"#
    ));
    source
}

fn bound_gateway_policy(origin_port: u16) -> String {
    let mut source = initial_policy(origin_port, false);
    source.push_str(
        r#"
[agents.alice.services.simple]
capability = "reader"
token = "simple-secret"
"#,
    );
    source
}

const SERVICE: &str = r#"
schema_version: 1
name: simple
default_host: 127.0.0.1
auth:
  type: bearer
  header: Authorization
  scheme: Bearer
  allow_http: true
capabilities:
  reader:
    routes:
      - methods: [GET, POST]
        path: /v1/value
      - methods: [GET]
        path: /v1/redirect
"#;

const OTHER_SERVICE: &str = r#"
schema_version: 1
name: other
default_host: 127.0.0.1
auth:
  type: bearer
  header: Authorization
  scheme: Bearer
  allow_http: true
capabilities:
  reader:
    routes:
      - methods: [GET]
        path: /v1/other
"#;

const NO_AUTH_SERVICE: &str = r#"
schema_version: 1
name: simple
default_host: localhost
capabilities:
  reader:
    routes:
      - methods: [GET]
        path: /v1/value
"#;

fn config(root: &Path) -> Config {
    Config {
        native_product: false,
        ingress_bindings: vec![],
        native_settings: None,
        native_config_dir: None,
        native_config_path: None,
        listeners: vec![
            AgentListener {
                agent_id: "alice".into(),
                socket_path: root.join("alice.sock"),
                source_id: None,
            },
            AgentListener {
                agent_id: "bob".into(),
                socket_path: root.join("bob.sock"),
                source_id: None,
            },
        ],
        data_dir: Some(root.join("data")),
        policy_file: Some(root.join("policy.toml")),
        gateway_builtin_services_dir: Some(root.join("builtin")),
        gateway_services_dir: Some(root.join("services")),
        network_guard_enabled: true,
        network_guard_block: true,
        network_guard_homoglyph: true,
        credential_guard_block: true,
        circuit_breaker_enabled: true,
        circuit_state_file: None,
        agent_api_enabled: true,
        test_context_block: true,
        test_context_inject_declared: false,
        test_context_declared_ttl: serde_json::json!(900),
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
        retired_event_log: Default::default(),
        parent_proxy: None,
        parent_proxy_agents: Vec::new(),
        parent_proxy_hosts: Vec::new(),
        target_ip_mappings: Vec::new(),
        upstream_ca_file: None,
        tls_ca_file: None,
        ignore_hosts: Vec::new(),
        via_token: Some("gateway-workflow-test".into()),
        inspection: None,
        collaboration: Default::default(),
        resource_diagnostics: Default::default(),
    }
}

fn interception_ca(root: &Path, config: &mut Config) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let certificate = params.self_signed(&key).unwrap();
    let path = root.join("interception-ca.pem");
    std::fs::write(
        &path,
        format!("{}{}", key.serialize_pem(), certificate.pem()),
    )
    .unwrap();
    config.tls_ca_file = Some(path);
}

async fn origin(listener: TcpListener, seen: Arc<Mutex<Vec<Vec<u8>>>>, redirect_port: u16) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let seen = seen.clone();
        tokio::spawn(async move {
            let mut request = Vec::new();
            let mut buffer = [0_u8; 4096];
            loop {
                let Ok(size) = stream.read(&mut buffer).await else {
                    return;
                };
                if size == 0 {
                    return;
                }
                request.extend_from_slice(&buffer[..size]);
                if let Some(split) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                    let content_length = std::str::from_utf8(&request[..split])
                        .ok()
                        .and_then(|headers| {
                            headers.lines().find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                        })
                        .unwrap_or(0);
                    if request.len() >= split + 4 + content_length {
                        break;
                    }
                }
            }
            let redirect = request
                .windows(b"GET /v1/redirect".len())
                .any(|window| window == b"GET /v1/redirect");
            seen.lock().unwrap().push(request);
            let body: &[u8] = if redirect { b"redirect" } else { b"ok" };
            let response = if redirect {
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.2:{redirect_port}/evil?next=%252F\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
            } else {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
            };
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.write_all(body).await;
        });
    }
}

async fn raw_http(socket: &Path, request: &[u8]) -> Vec<u8> {
    raw_http_with_read_timeout(socket, request, Duration::from_secs(3)).await
}

async fn raw_http_with_read_timeout(
    socket: &Path,
    request: &[u8],
    read_timeout: Duration,
) -> Vec<u8> {
    let mut stream = UnixStream::connect(socket).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(read_timeout, stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    response
}

async fn admin_http(port: u16, request: &[u8]) -> Vec<u8> {
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    stream.write_all(request).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    response
}

fn body(response: &[u8]) -> &[u8] {
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap();
    &response[split + 4..]
}

fn response_header(response: &[u8], name: &str) -> Option<String> {
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")?;
    std::str::from_utf8(&response[..split])
        .ok()?
        .lines()
        .find_map(|line| {
            let (header, value) = line.split_once(':')?;
            header
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
}

async fn wait_for_audit_event(path: &Path, name: &str) -> Value {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(content) = std::fs::read_to_string(path)
                && let Some(event) = content.lines().find_map(|line| {
                    let value = serde_json::from_str::<Value>(line).ok()?;
                    (value["event"] == name).then_some(value)
                })
            {
                return event;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap()
}

async fn wait_for_audit_count(path: &Path, name: &str, request_id: &str, count: usize) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(content) = std::fs::read_to_string(path) {
                let observed = content
                    .lines()
                    .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                    .filter(|event| event["event"] == name && event["request_id"] == request_id)
                    .count();
                if observed >= count {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {count} {name} audit events"));
}

async fn approve_service_with_existing_consumer(
    root: &Path,
    pending: &[u8],
    credential: &str,
) -> std::process::Output {
    let request_id = response_header(pending, "x-safeyolo-request-id").unwrap();
    let root = root.to_path_buf();
    let credential = credential.to_owned();
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let script = r#"
import json
import os
import sys
from pathlib import Path
from safeyolo.api import AdminAPI
from safeyolo.operator_approvals import approve

root = Path(sys.argv[1])
ready = json.loads((root / "ready.json").read_text())
api = AdminAPI(base_url=f"http://127.0.0.1:{ready['admin_port']}",
               token=(root / "admin-token").read_text().strip(), timeout=3)
# Repeated traffic can refer to one canonical pending request. Resolve the
# response's request ID before selecting that same record from discovery.
selected = api.approval(sys.argv[2])
events = [event for event in api.pending_approvals()
          if all(event.get(key) == selected.get(key)
                 for key in ("approval_id", "request_id", "agent", "action"))]
assert len(events) == 1, events
event = events[0]
assert event["approval"]["approval_type"] == "service", event
assert all(event["action"][key] == value for key, value in {
    "kind": "service_authorize", "agent": "alice",
    "agent_id": "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "service": "simple", "capability": "reader",
}.items()), event
result = approve(event, api, service_credential=os.environ["TEST_SERVICE_CREDENTIAL"])
assert result == "authorized", result
"#;
    // The real operator client makes synchronous HTTP calls. Keep the native
    // proxy and concurrent fixtures running on this test's Tokio runtime.
    tokio::task::spawn_blocking(move || {
        let python = std::env::var_os("SAFEYOLO_PYTHON")
            .unwrap_or_else(|| repository.join(".venv/bin/python").into_os_string());
        Command::new(python)
            .current_dir(repository)
            .env("PYTHONPATH", repository.join("tests/reference"))
            .env("TEST_SERVICE_CREDENTIAL", credential)
            .args(["-c", script, root.to_str().unwrap(), &request_id])
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

fn replace_service_request(credential: &str) -> Vec<u8> {
    let body = serde_json::to_vec(&serde_json::json!({
        "service":"simple",
        "capability":"reader",
        "credential":credential,
    }))
    .unwrap();
    format!(
        "POST /admin/agents/alice/services HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer operator-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        String::from_utf8_lossy(&body)
    )
    .into_bytes()
}

fn status(response: &[u8], expected: &str) {
    let line_end = response
        .windows(2)
        .position(|window| window == b"\r\n")
        .unwrap();
    assert!(
        std::str::from_utf8(&response[..line_end])
            .unwrap()
            .contains(expected),
        "expected {expected}, got {}",
        String::from_utf8_lossy(response)
    );
}

fn request_access_with(token: Option<&str>, payload: &[u8]) -> Vec<u8> {
    let authorization = token.map_or(String::new(), |token| {
        format!("Authorization: Bearer {token}\r\n")
    });
    format!(
        "POST http://_safeyolo.proxy.internal/gateway/request-access HTTP/1.1\r\nHost: _safeyolo.proxy.internal\r\n{authorization}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        String::from_utf8_lossy(payload)
    ).into_bytes()
}

fn request_access() -> Vec<u8> {
    request_access_with(
        Some("agent-token"),
        br#"{"service":"simple","capability":"reader","reason":"integration"}"#,
    )
}

async fn wait_for_alice(socket: &Path) -> Value {
    tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let request = b"GET http://_safeyolo.proxy.internal/gateway/services HTTP/1.1\r\nHost: _safeyolo.proxy.internal\r\nAuthorization: Bearer agent-token\r\nConnection: close\r\n\r\n";
            let response = raw_http(socket, request).await;
            if response.starts_with(b"HTTP/1.1 503") {
                eprintln!("gateway view 503: {}", String::from_utf8_lossy(body(&response)));
            }
            if response.starts_with(b"HTTP/1.1 200") {
                let value: Value = serde_json::from_slice(body(&response)).unwrap();
                if value["authorized"]["simple"]["token"].as_str().is_some() {
                    return value;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }).await.unwrap()
}

async fn wait_for_alice_token_change(socket: &Path, previous: &str) -> Value {
    tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let value = wait_for_alice(socket).await;
            if value["authorized"]["simple"]["token"]
                .as_str()
                .is_some_and(|token| token != previous)
            {
                return value;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap()
}

async fn wait_for_gateway_outcome(path: &Path, outcome: &str) -> Value {
    loop {
        if let Ok(content) = std::fs::read_to_string(path)
            && let Some(event) = content.lines().find_map(|line| {
                let value = serde_json::from_str::<Value>(line).ok()?;
                (value["event"] == "gateway.evaluated" && value["details"]["outcome"] == outcome)
                    .then_some(value)
            })
        {
            return event;
        }
        tokio::task::yield_now().await;
    }
}

async fn send_agent_request(
    socket: &Path,
    port: u16,
    token: &str,
    host: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> Vec<u8> {
    let request = format!(
        "{method} http://{host}:{port}{path} HTTP/1.1\r\nHost: {host}:{port}\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        String::from_utf8_lossy(body),
    );
    raw_http(socket, request.as_bytes()).await
}

/// Model the client that follows an origin redirect. It takes the authority
/// and path from the origin's Location header, then deliberately presents the
/// gateway token again on the new authority. The proxy must reject that second
/// hop before it can reach the wrong-origin listener.
async fn follow_origin_redirect(socket: &Path, redirect: &[u8], token: &str) -> Vec<u8> {
    let location = response_header(redirect, "location").expect("origin redirect location");
    let (scheme, authority_and_path) = location
        .split_once("://")
        .expect("absolute origin redirect");
    assert_eq!(scheme, "http");
    let (authority, path) = authority_and_path
        .split_once('/')
        .expect("redirect authority and path");
    let (host, port) = authority.rsplit_once(':').expect("redirect authority port");
    let port = port.parse().expect("redirect port");
    send_agent_request(socket, port, token, host, "GET", &format!("/{path}"), b"").await
}

async fn send_agent(socket: &Path, port: u16, token: &str, host: &str) -> Vec<u8> {
    send_agent_with_scheme(socket, port, token, host, "http").await
}

async fn send_agent_with_scheme(
    socket: &Path,
    port: u16,
    token: &str,
    host: &str,
    scheme: &str,
) -> Vec<u8> {
    send_agent_with_scheme_and_headers(
        socket,
        port,
        token,
        host,
        scheme,
        "",
        Duration::from_secs(3),
    )
    .await
}

async fn send_agent_with_scheme_and_headers(
    socket: &Path,
    port: u16,
    token: &str,
    host: &str,
    scheme: &str,
    headers: &str,
    read_timeout: Duration,
) -> Vec<u8> {
    let request = agent_request_with_scheme_and_headers(port, token, host, scheme, headers);
    raw_http_with_read_timeout(socket, request.as_bytes(), read_timeout).await
}

fn agent_request_with_scheme_and_headers(
    port: u16,
    token: &str,
    host: &str,
    scheme: &str,
    headers: &str,
) -> String {
    format!(
        "GET {scheme}://{host}:{port}/v1/value?sig=%252F HTTP/1.1\r\nHost: {host}:{port}\r\nAuthorization: Bearer {token}\r\n{headers}Content-Length: 0\r\nConnection: close\r\n\r\n"
    )
}

// A held provider response is bounded by the fixture's readiness/control
// stages and by its response deadline after release, rather than raw_http's
// deadline starting before the fixture intentionally holds the provider.
async fn send_held_agent(socket: &Path, port: u16, token: &str, host: &str) -> Vec<u8> {
    let request = agent_request_with_scheme_and_headers(port, token, host, "http", "");
    raw_http_without_timeout(socket, request.as_bytes()).await
}

async fn agent_flow_read(socket: &Path, path: &str) -> (u16, Value) {
    let request = format!(
        "GET http://_safeyolo.proxy.internal{path} HTTP/1.1\r\nHost: _safeyolo.proxy.internal\r\nAuthorization: Bearer agent-token\r\nConnection: close\r\n\r\n"
    );
    let response = raw_http(socket, request.as_bytes()).await;
    let status = std::str::from_utf8(&response)
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, serde_json::from_slice(body(&response)).unwrap())
}

async fn wait_for_owned_flow(socket: &Path) -> Value {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let (status, flows) = agent_flow_read(socket, "/api/flows/search").await;
            if status == 200
                && flows["count"] == 1
                && let Some(id) = flows["flows"][0]["id"].as_i64()
            {
                let (status, detail) = agent_flow_read(socket, &format!("/api/flows/{id}")).await;
                if status == 200 {
                    return detail;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("gateway flow was not available through the scoped Agent API")
}

fn assert_jsonl_rows_exclude_canaries(path: &Path, canaries: &[&str]) -> Vec<Value> {
    let text = std::fs::read_to_string(path).unwrap();
    assert!(!text.is_empty(), "expected routine JSONL evidence");
    text.lines()
        .enumerate()
        .map(|(index, line)| {
            let row: Value = serde_json::from_str(line).unwrap();
            let rendered = serde_json::to_string(&row).unwrap();
            for canary in canaries {
                assert!(
                    !rendered.contains(canary),
                    "credential canary reached routine JSONL row {}",
                    index + 1
                );
            }
            row
        })
        .collect()
}

async fn send_agent_with_unrelated_credential(
    socket: &Path,
    port: u16,
    token: &str,
    host: &str,
) -> Vec<u8> {
    let request = format!(
        "GET http://{host}:{port}/v1/value?sig=%252F HTTP/1.1\r\nHost: {host}:{port}\r\nAuthorization: Bearer {token}\r\nX-Api-Key: unrelated-synthetic\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    raw_http(socket, request.as_bytes()).await
}

async fn raw_http_without_timeout(socket: &Path, request: &[u8]) -> Vec<u8> {
    let mut stream = UnixStream::connect(socket).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    response
}

async fn held_refresh_response(
    phase: impl std::fmt::Debug,
    request: tokio::task::JoinHandle<Vec<u8>>,
) -> Vec<u8> {
    // The provider can report readiness before the proxy has registered the
    // next phase's timer. Drive the paused clock in steps so live socket I/O
    // can reach that timer, and fail instead of waiting forever if it cannot.
    for _ in 0..12 {
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        if request.is_finished() {
            return request.await.unwrap();
        }
    }
    panic!("held refresh {phase:?} did not finish within 12 seconds of paused time");
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeldRefreshPhase {
    BeforeRequest,
    Send,
    Body,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeldParentPhase {
    ParentTls,
    Connect,
    OriginTls,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LiveVaultFailure {
    Save,
    Unavailable,
}

/// Run one refresh response through the complete native UDS gateway path. The
/// endpoint and origin are local TCP listeners, and the binding is loaded from
/// the real policy/vault files rather than a hand-built injection result.
async fn run_live_refresh_response_case(
    response_status: u16,
    response_body: &'static [u8],
    expected_reason: &'static str,
    vault_failure: Option<LiveVaultFailure>,
    activation_failure: bool,
    held_phase: Option<HeldRefreshPhase>,
) {
    let case = format!(
        "provider HTTP {response_status}, {expected_reason}, vault={vault_failure:?}, activation={activation_failure}, phase={held_phase:?}"
    );
    let root = tempfile::tempdir().unwrap();
    let root_path = root.path();
    for directory in ["data", "builtin", "services"] {
        std::fs::create_dir_all(root_path.join(directory)).unwrap();
    }
    std::fs::write(root_path.join("admin-token"), b"operator-token").unwrap();
    std::fs::write(root_path.join("data/agent_token"), b"agent-token").unwrap();
    std::fs::write(
        root_path.join("services/simple.yaml"),
        SERVICE.replace(
            "allow_http: true",
            "allow_http: true\n  refresh_on_401: true",
        ),
    )
    .unwrap();

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let origin_seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let origin_task = tokio::spawn(origin(origin_listener, origin_seen.clone(), origin_port));
    let token_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let token_port = token_listener.local_addr().unwrap().port();
    let token_seen = Arc::new(Mutex::new(Vec::new()));
    let token_ready = Arc::new(Notify::new());
    let token_release = Arc::new(Notify::new());
    let mut token_task = tokio::spawn({
        let data_path = root_path.join("data");
        let token_seen = token_seen.clone();
        let token_ready = token_ready.clone();
        let token_release = token_release.clone();
        async move {
            let Ok((mut stream, _)) = token_listener.accept().await else {
                return;
            };
            if held_phase == Some(HeldRefreshPhase::BeforeRequest) {
                token_ready.notify_one();
                token_release.notified().await;
                return;
            }
            let mut request = Vec::new();
            let mut buffer = [0_u8; 4096];
            loop {
                let Ok(size) = stream.read(&mut buffer).await else {
                    return;
                };
                if size == 0 {
                    return;
                }
                request.extend_from_slice(&buffer[..size]);
                if let Some(split) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                    let length = std::str::from_utf8(&request[..split])
                        .ok()
                        .and_then(|headers| {
                            headers.lines().find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                        })
                        .unwrap_or(0);
                    if request.len() >= split + 4 + length {
                        break;
                    }
                }
            }
            token_seen.lock().unwrap().push(request);
            if vault_failure == Some(LiveVaultFailure::Save) {
                use std::os::unix::fs::PermissionsExt;
                // The request has already loaded a real credential snapshot.
                // Keep its vault and lock readable/writable, but deny creation
                // of the atomic-save temporary file after the provider replies.
                assert!(data_path.join("credentials.enc").is_file());
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(data_path.join("credentials.lock"))
                    .unwrap();
                std::fs::set_permissions(&data_path, std::fs::Permissions::from_mode(0o500))
                    .unwrap();
            }
            if activation_failure || held_phase == Some(HeldRefreshPhase::Send) {
                token_ready.notify_one();
                token_release.notified().await;
            }
            let response = format!(
                "HTTP/1.1 {} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                response_status,
                response_body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            if held_phase == Some(HeldRefreshPhase::Body) {
                token_ready.notify_one();
                token_release.notified().await;
                return;
            }
            let _ = stream.write_all(response_body).await;
        }
    });

    std::fs::write(
        root_path.join("policy.toml"),
        bound_gateway_policy(origin_port),
    )
    .unwrap();
    std::fs::write(root_path.join("data/credentials.key"), PASS).unwrap();
    let vault_path = root_path.join("data/credentials.enc");
    let vault = Vault::unlock(&vault_path, &Secret::new(PASS)).unwrap();
    let mut oauth = Credential::new(
        "simple-secret",
        "oauth2",
        Secret::new("synthetic-expired-access"),
    );
    oauth.refresh_token = Some(Secret::new("synthetic-refresh"));
    oauth.token_url = Some(format!("http://127.0.0.1:{token_port}/oauth/token"));
    oauth.client_id = Some("synthetic-client".into());
    oauth.client_secret = Some(Secret::new("synthetic-client-secret"));
    oauth.expires_at = Some("2020-01-01T00:00:00+00:00".into());
    vault.store(oauth).unwrap();

    let socket = root_path.join("alice.sock");
    let proxy = Proxy::start(config(root_path)).await.unwrap();
    let view = wait_for_alice(&socket).await;
    let gateway_token = view["authorized"]["simple"]["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let original_vault = std::fs::read(&vault_path).unwrap();
    let data_permissions = std::fs::metadata(root_path.join("data"))
        .unwrap()
        .permissions();
    if vault_failure == Some(LiveVaultFailure::Unavailable) {
        std::fs::remove_file(&vault_path).unwrap();
        std::fs::create_dir(&vault_path).unwrap();
    }
    if activation_failure {
        let request = tokio::spawn({
            let socket = socket.clone();
            let gateway_token = gateway_token.clone();
            async move { send_held_agent(&socket, origin_port, &gateway_token, "127.0.0.1").await }
        });
        tokio::time::timeout(Duration::from_secs(3), token_ready.notified())
            .await
            .expect("refresh request did not reach provider");
        let shutdown = tokio::spawn(proxy.shutdown());
        token_release.notify_one();
        let response = tokio::time::timeout(Duration::from_secs(3), request)
            .await
            .expect("activation failure request hung")
            .unwrap();
        status(&response, "503");
        assert!(String::from_utf8_lossy(&response).contains(expected_reason));
        assert!(origin_seen.lock().unwrap().is_empty());
        assert_eq!(token_seen.lock().unwrap().len(), 1);
        tokio::time::timeout(Duration::from_secs(3), shutdown)
            .await
            .expect("proxy shutdown hung during activation failure")
            .unwrap();
        wait_for_audit_event(&root_path.join("audit.jsonl"), "gateway.refresh_failed").await;
        let events = std::fs::read_to_string(root_path.join("audit.jsonl")).unwrap();
        let audit = std::fs::read_to_string(root_path.join("audit.jsonl")).unwrap();
        assert!(audit.contains(expected_reason));
        assert!(!events.contains("synthetic-activation-failed"));
        assert!(!audit.contains("synthetic-activation-failed"));
        assert_eq!(
            Vault::unlock(&vault_path, &Secret::new(PASS))
                .unwrap()
                .get("simple-secret")
                .unwrap()
                .unwrap()
                .value
                .expose_secret(),
            "synthetic-expired-access"
        );
        return;
    }
    if let Some(phase) = held_phase {
        let request = tokio::spawn({
            let socket = socket.clone();
            let gateway_token = gateway_token.clone();
            async move {
                let request = format!(
                    "GET http://127.0.0.1:{origin_port}/v1/value?sig=%252F HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nAuthorization: Bearer {gateway_token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                raw_http_without_timeout(&socket, request.as_bytes()).await
            }
        });
        token_ready.notified().await;
        let response = if phase == HeldRefreshPhase::Body {
            tokio::time::timeout(Duration::from_secs(15), request)
                .await
                .expect("held refresh body did not finish within 15 seconds")
                .unwrap()
        } else {
            held_refresh_response(phase, request).await
        };
        status(&response, "503");
        assert!(String::from_utf8_lossy(&response).contains(expected_reason));
        assert!(origin_seen.lock().unwrap().is_empty());
        assert_eq!(
            token_seen.lock().unwrap().len(),
            usize::from(held_phase != Some(HeldRefreshPhase::BeforeRequest))
        );
        token_release.notify_one();
        proxy.shutdown().await;
        origin_task.abort();
        token_task.abort();
        return;
    }
    let response = send_agent(&socket, origin_port, &gateway_token, "127.0.0.1").await;
    std::fs::set_permissions(root_path.join("data"), data_permissions).unwrap();
    let actual: Value = serde_json::from_slice(body(&response)).unwrap();
    assert!(
        response.starts_with(b"HTTP/1.1 503"),
        "{case}: expected HTTP 503"
    );
    assert_eq!(actual["reason_codes"], json!([expected_reason]), "{case}");
    assert!(
        origin_seen.lock().unwrap().is_empty(),
        "{case}: reached origin"
    );
    assert_eq!(
        token_seen.lock().unwrap().len(),
        usize::from(vault_failure != Some(LiveVaultFailure::Unavailable)),
        "{case}: provider request count"
    );
    if vault_failure == Some(LiveVaultFailure::Unavailable) {
        assert!(vault_path.is_dir());
        proxy.shutdown().await;
    } else {
        (&mut token_task).await.unwrap();
        wait_for_audit_event(&root_path.join("audit.jsonl"), "gateway.refresh_failed").await;
        assert_eq!(
            std::fs::read(&vault_path).unwrap(),
            original_vault,
            "{case}: failed refresh changed vault bytes"
        );
        proxy.shutdown().await;
    }
    let audit = std::fs::read_to_string(root_path.join("audit.jsonl")).unwrap();
    let event = if vault_failure == Some(LiveVaultFailure::Unavailable) {
        "gateway.deny"
    } else {
        "gateway.refresh_failed"
    };
    assert!(audit.contains(event), "{case}");
    assert!(audit.contains(expected_reason), "{case}");
    let rows: Vec<Value> = audit
        .lines()
        .map(|line| safeyolo_proxy::audit::parse_record(line).unwrap())
        .collect();
    let failure = rows.iter().find(|row| row["event"] == event).unwrap();
    let flow = rows
        .iter()
        .find(|row| row["event"] == "traffic.flow" && row["request_id"] == failure["request_id"])
        .unwrap();
    assert_eq!(flow["details"]["prepared_status"], 503);
    assert!(flow["details"]["upstream_status"].is_null());
    assert!(flow["details"]["server_connection_id"].is_null());
    let output = Command::new(
        std::env::var_os("SAFEYOLO_NATIVE_CLI")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_safeyolo").into()),
    )
    .args([
        "--dangerously-allow-root",
        "logs",
        "request",
        flow["request_id"].as_str().unwrap(),
        "--instance",
        flow["details"]["instance_id"].as_str().unwrap(),
        "--runtime",
        flow["details"]["runtime_id"].as_str().unwrap(),
        "--agent",
        "alice",
        "--file",
    ])
    .arg(root_path.join("audit.jsonl"))
    .arg("--json")
    .output()
    .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let lookup: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        lookup["records"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| &entry["record"] == failure)
    );
    for secret in [
        &gateway_token,
        "synthetic-expired-access",
        "synthetic-refresh",
        "synthetic-new",
        "synthetic-leaked",
    ] {
        assert!(
            !audit.contains(secret),
            "{case}: audit disclosed credential"
        );
        assert!(
            !String::from_utf8_lossy(&response).contains(secret),
            "{case}: response disclosed credential"
        );
    }
    origin_task.abort();
    token_task.abort();
}

/// Hold each configured parent transport boundary on the real refresh path.
/// The paused test clock keeps the production ten-second phase budget while
/// making parent TLS, CONNECT, and origin TLS timeout cases deterministic.
async fn run_live_parent_timeout_case(phase: HeldParentPhase) {
    let root = tempfile::tempdir().unwrap();
    let root_path = root.path();
    for directory in ["data", "builtin", "services"] {
        std::fs::create_dir_all(root_path.join(directory)).unwrap();
    }
    std::fs::write(root_path.join("admin-token"), b"operator-token").unwrap();
    std::fs::write(root_path.join("data/agent_token"), b"agent-token").unwrap();
    std::fs::write(
        root_path.join("services/simple.yaml"),
        SERVICE.replace(
            "allow_http: true",
            "allow_http: true\n  refresh_on_401: true",
        ),
    )
    .unwrap();
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let origin_seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let origin_release = Arc::new(Notify::new());
    let origin_ready = Arc::new(Notify::new());
    let origin_task = if phase == HeldParentPhase::OriginTls {
        let origin_release = origin_release.clone();
        let origin_ready = origin_ready.clone();
        Some(tokio::spawn(async move {
            let Ok((mut stream, _)) = origin_listener.accept().await else {
                return;
            };
            origin_ready.notify_one();
            origin_release.notified().await;
            let _ = stream.shutdown().await;
        }))
    } else {
        drop(origin_listener);
        None
    };

    let parent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let parent_port = parent_listener.local_addr().unwrap().port();
    let parent_ready = Arc::new(Notify::new());
    let parent_release = Arc::new(Notify::new());
    let (parent_task, token_url, mut runtime_config) = if phase == HeldParentPhase::ParentTls {
        let parent_ready = parent_ready.clone();
        let parent_release = parent_release.clone();
        let task = tokio::spawn(async move {
            let Ok((_socket, _)) = parent_listener.accept().await else {
                return;
            };
            parent_ready.notify_one();
            parent_release.notified().await;
        });
        (
            task,
            "http://provider.invalid/oauth/token".to_owned(),
            config(root_path),
        )
    } else {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let ca_path = root_path.join("parent-ca.pem");
        std::fs::write(&ca_path, cert.pem()).unwrap();
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        )
        .unwrap();
        let parent_ready_for_task = parent_ready.clone();
        let parent_release_for_task = parent_release.clone();
        let origin_ready_for_task = origin_ready.clone();
        let task = tokio::spawn(async move {
            let Ok((socket, _)) = parent_listener.accept().await else {
                return;
            };
            let Ok(mut stream) = TlsAcceptor::from(Arc::new(tls)).accept(socket).await else {
                return;
            };
            let Some(request) = read_refresh_request(&mut stream).await else {
                return;
            };
            assert!(request.starts_with(b"CONNECT provider.invalid:"));
            if phase == HeldParentPhase::Connect {
                parent_ready_for_task.notify_one();
                parent_release_for_task.notified().await;
                return;
            }
            if stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .is_err()
            {
                return;
            }
            let Ok(mut origin) = TcpStream::connect(("127.0.0.1", origin_port)).await else {
                return;
            };
            origin_ready_for_task.notified().await;
            parent_ready_for_task.notify_one();
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut origin).await;
        });
        let mut runtime_config = config(root_path);
        runtime_config.parent_proxy = Some(format!("https://localhost:{parent_port}"));
        runtime_config.upstream_ca_file = Some(ca_path);
        (
            task,
            format!("https://provider.invalid:{parent_port}/oauth/token"),
            runtime_config,
        )
    };
    if phase == HeldParentPhase::ParentTls {
        runtime_config.parent_proxy = Some(format!("https://127.0.0.1:{parent_port}"));
    }
    runtime_config.parent_proxy = runtime_config
        .parent_proxy
        .or_else(|| Some(format!("https://127.0.0.1:{parent_port}")));
    std::fs::write(
        root_path.join("services/simple.yaml"),
        SERVICE.replace(
            "allow_http: true",
            "allow_http: true\n  refresh_on_401: true",
        ),
    )
    .unwrap();
    std::fs::write(
        root_path.join("policy.toml"),
        bound_gateway_policy(origin_port),
    )
    .unwrap();
    std::fs::write(root_path.join("data/credentials.key"), PASS).unwrap();
    let vault_path = root_path.join("data/credentials.enc");
    let vault = Vault::unlock(&vault_path, &Secret::new(PASS)).unwrap();
    let mut oauth = Credential::new(
        "simple-secret",
        "oauth2",
        Secret::new("synthetic-expired-access"),
    );
    oauth.refresh_token = Some(Secret::new("synthetic-refresh"));
    oauth.token_url = Some(token_url);
    oauth.client_id = Some("synthetic-client".into());
    oauth.client_secret = Some(Secret::new("synthetic-client-secret"));
    oauth.expires_at = Some("2020-01-01T00:00:00+00:00".into());
    vault.store(oauth).unwrap();
    let socket = root_path.join("alice.sock");
    let proxy = Proxy::start(runtime_config).await.unwrap();
    let view = wait_for_alice(&socket).await;
    let gateway_token = view["authorized"]["simple"]["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let request = tokio::spawn({
        let socket = socket.clone();
        async move {
            let request = format!(
                "GET http://127.0.0.1:{origin_port}/v1/value HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nAuthorization: Bearer {gateway_token}\r\nConnection: close\r\n\r\n"
            );
            raw_http_without_timeout(&socket, request.as_bytes()).await
        }
    });
    parent_ready.notified().await;
    let response = held_refresh_response(phase, request).await;
    status(&response, "503");
    assert!(String::from_utf8_lossy(&response).contains("REFRESH_TRANSPORT"));
    assert!(origin_seen.lock().unwrap().is_empty());
    parent_release.notify_one();
    origin_release.notify_one();
    proxy.shutdown().await;
    parent_task.abort();
    if let Some(origin_task) = origin_task {
        origin_task.abort();
    }
}

#[derive(Clone, Copy)]
enum LiveVaultMutation {
    Edit,
    Delete,
    Replace,
    AdverseGeneration,
    Malformed,
    Empty,
    SaltChanged,
}

/// Hold the provider response while the native vault is edited through each
/// stale-generation path. The response must be rejected as superseded and the
/// replacement token must never reach either the vault or the origin.
async fn run_live_superseded_case(mutation: LiveVaultMutation, response_timeout: Duration) {
    let root = tempfile::tempdir().unwrap();
    let root_path = root.path();
    for directory in ["data", "builtin", "services"] {
        std::fs::create_dir_all(root_path.join(directory)).unwrap();
    }
    std::fs::write(root_path.join("admin-token"), b"operator-token").unwrap();
    std::fs::write(root_path.join("data/agent_token"), b"agent-token").unwrap();
    std::fs::write(
        root_path.join("services/simple.yaml"),
        SERVICE.replace(
            "allow_http: true",
            "allow_http: true\n  refresh_on_401: true",
        ),
    )
    .unwrap();
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let origin_seen = Arc::new(Mutex::new(Vec::new()));
    let origin_task = tokio::spawn(origin(origin_listener, origin_seen.clone(), origin_port));
    let token_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let token_port = token_listener.local_addr().unwrap().port();
    let token_seen = Arc::new(Mutex::new(Vec::new()));
    let token_ready = Arc::new(Notify::new());
    let token_release = Arc::new(Notify::new());
    let token_task = tokio::spawn({
        let token_seen = token_seen.clone();
        let token_ready = token_ready.clone();
        let token_release = token_release.clone();
        async move {
            let Ok((mut stream, _)) = token_listener.accept().await else {
                return;
            };
            let mut request = Vec::new();
            let mut buffer = [0_u8; 4096];
            loop {
                let Ok(size) = stream.read(&mut buffer).await else {
                    return;
                };
                if size == 0 {
                    return;
                }
                request.extend_from_slice(&buffer[..size]);
                if let Some(split) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                    let length = std::str::from_utf8(&request[..split])
                        .ok()
                        .and_then(|headers| {
                            headers.lines().find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                        })
                        .unwrap_or(0);
                    if request.len() >= split + 4 + length {
                        break;
                    }
                }
            }
            token_seen.lock().unwrap().push(request);
            token_ready.notify_one();
            token_release.notified().await;
            let body = br#"{"access_token":"synthetic-refresh-result","expires_in":3600}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.write_all(body).await;
        }
    });
    std::fs::write(
        root_path.join("policy.toml"),
        bound_gateway_policy(origin_port),
    )
    .unwrap();
    std::fs::write(root_path.join("data/credentials.key"), PASS).unwrap();
    let vault_path = root_path.join("data/credentials.enc");
    let vault = Vault::unlock(&vault_path, &Secret::new(PASS)).unwrap();
    let mut oauth = Credential::new(
        "simple-secret",
        "oauth2",
        Secret::new("synthetic-expired-access"),
    );
    oauth.refresh_token = Some(Secret::new("synthetic-refresh"));
    oauth.token_url = Some(format!("http://127.0.0.1:{token_port}/oauth/token"));
    oauth.client_id = Some("synthetic-client".into());
    oauth.client_secret = Some(Secret::new("synthetic-client-secret"));
    oauth.expires_at = Some("2020-01-01T00:00:00+00:00".into());
    vault.store(oauth.clone()).unwrap();
    let socket = root_path.join("alice.sock");
    let proxy = Proxy::start(config(root_path)).await.unwrap();
    let view = wait_for_alice(&socket).await;
    let gateway_token = view["authorized"]["simple"]["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let request = tokio::spawn({
        let socket = socket.clone();
        async move { send_held_agent(&socket, origin_port, &gateway_token, "127.0.0.1").await }
    });
    tokio::time::timeout(response_timeout, token_ready.notified())
        .await
        .expect("refresh request did not reach provider");
    let edited = {
        let mut credential = oauth.clone();
        credential.value = Secret::new("synthetic-external-edit");
        credential
    };
    match mutation {
        LiveVaultMutation::Edit => vault.store(edited.clone()).unwrap(),
        LiveVaultMutation::Delete => {
            vault.remove("simple-secret").unwrap();
        }
        LiveVaultMutation::Replace => vault
            .store(Credential::new(
                "simple-secret",
                "bearer",
                Secret::new("synthetic-replacement"),
            ))
            .unwrap(),
        LiveVaultMutation::AdverseGeneration => {
            vault.remove("simple-secret").unwrap();
            vault.store(edited.clone()).unwrap();
        }
        LiveVaultMutation::Malformed => {
            std::fs::write(&vault_path, b"malformed-vault").unwrap();
        }
        LiveVaultMutation::Empty => {
            std::fs::write(&vault_path, []).unwrap();
        }
        LiveVaultMutation::SaltChanged => {
            let alternate_path = root_path.join("alternate-vault.yaml.enc");
            let alternate = Vault::unlock(&alternate_path, &Secret::new(PASS)).unwrap();
            alternate.store(edited.clone()).unwrap();
            std::fs::copy(alternate_path, &vault_path).unwrap();
        }
    }
    token_release.notify_one();
    let response = tokio::time::timeout(response_timeout, request)
        .await
        .expect("superseded request hung")
        .unwrap();
    status(&response, "503");
    assert!(String::from_utf8_lossy(&response).contains("REFRESH_SUPERSEDED"));
    assert!(origin_seen.lock().unwrap().is_empty());
    assert_eq!(token_seen.lock().unwrap().len(), 1);
    match mutation {
        LiveVaultMutation::Malformed | LiveVaultMutation::Empty => {
            assert!(Vault::unlock(&vault_path, &Secret::new(PASS)).is_err());
        }
        LiveVaultMutation::SaltChanged => assert_eq!(
            Vault::unlock(&vault_path, &Secret::new(PASS))
                .unwrap()
                .get("simple-secret")
                .unwrap()
                .unwrap()
                .value
                .expose_secret(),
            "synthetic-external-edit"
        ),
        mutation => {
            let current = Vault::unlock(&vault_path, &Secret::new(PASS))
                .unwrap()
                .get("simple-secret")
                .unwrap();
            match mutation {
                LiveVaultMutation::Delete => assert!(current.is_none()),
                LiveVaultMutation::Replace => assert_eq!(
                    current.unwrap().value.expose_secret(),
                    "synthetic-replacement"
                ),
                LiveVaultMutation::Edit | LiveVaultMutation::AdverseGeneration => assert_eq!(
                    current.unwrap().value.expose_secret(),
                    "synthetic-external-edit"
                ),
                _ => unreachable!(),
            }
        }
    }
    wait_for_audit_event(&root_path.join("audit.jsonl"), "gateway.refresh_failed").await;
    let events = std::fs::read_to_string(root_path.join("audit.jsonl")).unwrap();
    assert!(events.contains("REFRESH_SUPERSEDED"));
    let audit = std::fs::read_to_string(root_path.join("audit.jsonl")).unwrap();
    assert!(!audit.contains("synthetic-refresh-result"));
    proxy.shutdown().await;
    origin_task.abort();
    token_task.abort();
}

/// Exercise refresh waiters over the real request owner. One case cancels a
/// follower while the leader is held; the other shuts down the only waiter
/// while its provider response is held. Both cases must release their owned
/// work without publishing a token or sending an origin request after cancel.
async fn run_live_cancellation_case(shutdown: bool) {
    let root = tempfile::tempdir().unwrap();
    let root_path = root.path();
    for directory in ["data", "builtin", "services"] {
        std::fs::create_dir_all(root_path.join(directory)).unwrap();
    }
    std::fs::write(root_path.join("admin-token"), b"operator-token").unwrap();
    std::fs::write(root_path.join("data/agent_token"), b"agent-token").unwrap();
    std::fs::write(
        root_path.join("services/simple.yaml"),
        SERVICE.replace(
            "allow_http: true",
            "allow_http: true\n  refresh_on_401: true",
        ),
    )
    .unwrap();
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let origin_seen = Arc::new(Mutex::new(Vec::new()));
    let origin_task = tokio::spawn(origin(origin_listener, origin_seen.clone(), origin_port));
    let token_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let token_port = token_listener.local_addr().unwrap().port();
    let token_seen = Arc::new(Mutex::new(Vec::new()));
    let token_ready = Arc::new(Notify::new());
    let token_release = Arc::new(Notify::new());
    let token_task = tokio::spawn({
        let token_seen = token_seen.clone();
        let token_ready = token_ready.clone();
        let token_release = token_release.clone();
        async move {
            let Ok((mut stream, _)) = token_listener.accept().await else {
                return;
            };
            let mut request = Vec::new();
            let mut buffer = [0_u8; 4096];
            loop {
                let Ok(size) = stream.read(&mut buffer).await else {
                    return;
                };
                if size == 0 {
                    return;
                }
                request.extend_from_slice(&buffer[..size]);
                if let Some(split) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                    let length = std::str::from_utf8(&request[..split])
                        .ok()
                        .and_then(|headers| {
                            headers.lines().find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                        })
                        .unwrap_or(0);
                    if request.len() >= split + 4 + length {
                        break;
                    }
                }
            }
            token_seen.lock().unwrap().push(request);
            token_ready.notify_one();
            token_release.notified().await;
            let body = br#"{"access_token":"synthetic-cancel-result","expires_in":3600}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.write_all(body).await;
        }
    });
    std::fs::write(
        root_path.join("policy.toml"),
        bound_gateway_policy(origin_port),
    )
    .unwrap();
    std::fs::write(root_path.join("data/credentials.key"), PASS).unwrap();
    let vault_path = root_path.join("data/credentials.enc");
    let vault = Vault::unlock(&vault_path, &Secret::new(PASS)).unwrap();
    let mut oauth = Credential::new(
        "simple-secret",
        "oauth2",
        Secret::new("synthetic-expired-access"),
    );
    oauth.refresh_token = Some(Secret::new("synthetic-refresh"));
    oauth.token_url = Some(format!("http://127.0.0.1:{token_port}/oauth/token"));
    oauth.client_id = Some("synthetic-client".into());
    oauth.client_secret = Some(Secret::new("synthetic-client-secret"));
    oauth.expires_at = Some("2020-01-01T00:00:00+00:00".into());
    vault.store(oauth).unwrap();
    let socket = root_path.join("alice.sock");
    let proxy = Proxy::start(config(root_path)).await.unwrap();
    let view = wait_for_alice(&socket).await;
    let gateway_token = view["authorized"]["simple"]["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let leader = tokio::spawn({
        let socket = socket.clone();
        let gateway_token = gateway_token.clone();
        async move { send_held_agent(&socket, origin_port, &gateway_token, "127.0.0.1").await }
    });
    tokio::time::timeout(Duration::from_secs(3), token_ready.notified())
        .await
        .expect("refresh request did not reach provider");
    if shutdown {
        // Cancel the only waiter while the response is held, then shut down
        // the process owner. Releasing the provider latch lets its native
        // listener task finish after the request owner has disappeared.
        leader.abort();
        proxy.shutdown().await;
        token_release.notify_one();
        let _ = tokio::time::timeout(Duration::from_secs(3), leader).await;
        assert!(origin_seen.lock().unwrap().is_empty());
        assert_eq!(token_seen.lock().unwrap().len(), 1);
    } else {
        let follower = tokio::spawn({
            let socket = socket.clone();
            let gateway_token = gateway_token.clone();
            async move { send_held_agent(&socket, origin_port, &gateway_token, "127.0.0.1").await }
        });
        tokio::time::timeout(
            Duration::from_secs(3),
            wait_for_gateway_outcome(&root_path.join("audit.jsonl"), "refresh_follower"),
        )
        .await
        .expect("follower did not join the held refresh");
        follower.abort();
        token_release.notify_one();
        let response = tokio::time::timeout(Duration::from_secs(3), leader)
            .await
            .expect("leader hung after follower cancellation")
            .unwrap();
        status(&response, "200");
        tokio::time::timeout(Duration::from_secs(3), async {
            while origin_seen.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(origin_seen.lock().unwrap().len(), 1);
        assert_eq!(token_seen.lock().unwrap().len(), 1);
        proxy.shutdown().await;
    }
    origin_task.abort();
    token_task.abort();
}

async fn read_refresh_request<S>(stream: &mut S) -> Option<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let mut request = Vec::new();
    let mut buffer = [0_u8; 4096];
    loop {
        let size = stream.read(&mut buffer).await.ok()?;
        if size == 0 {
            return None;
        }
        request.extend_from_slice(&buffer[..size]);
        if let Some(split) = request.windows(4).position(|window| window == b"\r\n\r\n") {
            let length = std::str::from_utf8(&request[..split])
                .ok()
                .and_then(|headers| {
                    headers.lines().find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())
                            .flatten()
                    })
                })
                .unwrap_or(0);
            if request.len() >= split + 4 + length {
                return Some(request);
            }
        }
    }
}

async fn serve_refresh_response<S>(
    mut stream: S,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
    origin_port: Option<u16>,
    parent_connects: Option<Arc<Mutex<Vec<Vec<u8>>>>>,
    refresh_origin_port: Option<u16>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(request) = read_refresh_request(&mut stream).await else {
        return;
    };
    let is_refresh = request.starts_with(b"POST ");
    if is_refresh {
        seen.lock().unwrap().push(request.clone());
    }
    if request.starts_with(b"CONNECT ")
        && let Some(origin_port) = origin_port
    {
        if let Some(parent_connects) = parent_connects {
            parent_connects.lock().unwrap().push(request.clone());
        }
        let target = request
            .split(|byte| *byte == b'\r' || *byte == b'\n')
            .next()
            .unwrap_or_default();
        let origin_port = if target.starts_with(b"CONNECT provider.invalid:") {
            refresh_origin_port.unwrap_or(origin_port)
        } else {
            origin_port
        };
        let Ok(mut origin) = tokio::net::TcpStream::connect(("127.0.0.1", origin_port)).await
        else {
            return;
        };
        if stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        let _ = tokio::io::copy_bidirectional(&mut stream, &mut origin).await;
        return;
    }
    if !is_refresh && let Some(origin_port) = origin_port {
        let Ok(mut origin) = tokio::net::TcpStream::connect(("127.0.0.1", origin_port)).await
        else {
            return;
        };
        if origin.write_all(&request).await.is_err() {
            return;
        }
        let mut response = Vec::new();
        if origin.read_to_end(&mut response).await.is_err() {
            return;
        }
        let _ = stream.write_all(&response).await;
        return;
    }
    let body = if is_refresh {
        &br#"{"access_token":"synthetic-route-result","expires_in":3600}"#[..]
    } else {
        &b"ok"[..]
    };
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.write_all(body).await;
}

async fn serve_origin_response<S>(mut stream: S, seen: Arc<Mutex<Vec<Vec<u8>>>>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(request) = read_refresh_request(&mut stream).await else {
        return;
    };
    seen.lock().unwrap().push(request);
    let body = b"ok";
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.write_all(body).await;
}

#[derive(Clone, Copy, Debug)]
enum LiveRefreshRoute {
    DirectTls,
    ParentHttp,
    ParentTls,
}

/// Drive refresh through direct HTTPS and both configured parent transport
/// forms. Each case uses the production egress route and a controlled native
/// server, then verifies the replacement reaches the origin only once.
async fn run_live_refresh_route_case(route: LiveRefreshRoute) {
    let root = tempfile::tempdir().unwrap();
    let root_path = root.path();
    for directory in ["data", "builtin", "services"] {
        std::fs::create_dir_all(root_path.join(directory)).unwrap();
    }
    std::fs::write(root_path.join("admin-token"), b"operator-token").unwrap();
    std::fs::write(root_path.join("data/agent_token"), b"agent-token").unwrap();
    std::fs::write(
        root_path.join("services/simple.yaml"),
        SERVICE.replace(
            "allow_http: true",
            "allow_http: true\n  refresh_on_401: true",
        ),
    )
    .unwrap();
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let origin_seen = Arc::new(Mutex::new(Vec::new()));
    let (origin_task, origin_certificate) = if matches!(route, LiveRefreshRoute::ParentTls) {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let certificate_pem = cert.pem();
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        )
        .unwrap();
        let seen = origin_seen.clone();
        let task = tokio::spawn(async move {
            let Ok((socket, _)) = origin_listener.accept().await else {
                return;
            };
            let Ok(stream) = TlsAcceptor::from(Arc::new(tls)).accept(socket).await else {
                return;
            };
            serve_origin_response(stream, seen).await;
        });
        (task, Some(certificate_pem))
    } else {
        (
            tokio::spawn(origin(origin_listener, origin_seen.clone(), origin_port)),
            None,
        )
    };
    let token_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let token_port = token_listener.local_addr().unwrap().port();
    let token_seen = Arc::new(Mutex::new(Vec::new()));
    let parent_connects = Arc::new(Mutex::new(Vec::new()));
    let mut runtime_config = config(root_path);
    let token_url = match route {
        LiveRefreshRoute::DirectTls => {
            let rcgen::CertifiedKey { cert, signing_key } =
                rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let ca_path = root_path.join("refresh-ca.pem");
            std::fs::write(&ca_path, cert.pem()).unwrap();
            runtime_config.upstream_ca_file = Some(ca_path);
            let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
            )
            .unwrap();
            let token_seen_for_tls = token_seen.clone();
            tokio::spawn(async move {
                let Ok((socket, _)) = token_listener.accept().await else {
                    return;
                };
                let Ok(stream) = TlsAcceptor::from(Arc::new(tls)).accept(socket).await else {
                    return;
                };
                serve_refresh_response(stream, token_seen_for_tls, None, None, None).await;
            });
            format!("https://localhost:{token_port}/oauth/token")
        }
        LiveRefreshRoute::ParentHttp => {
            let parent_port = token_listener.local_addr().unwrap().port();
            runtime_config.parent_proxy = Some(format!("http://127.0.0.1:{parent_port}"));
            let seen = token_seen.clone();
            tokio::spawn(async move {
                while let Ok((socket, _)) = token_listener.accept().await {
                    serve_refresh_response(socket, seen.clone(), Some(origin_port), None, None)
                        .await;
                }
            });
            "http://provider.invalid/oauth/token".into()
        }
        LiveRefreshRoute::ParentTls => {
            interception_ca(root_path, &mut runtime_config);
            let token_origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let token_origin_port = token_origin_listener.local_addr().unwrap().port();
            let rcgen::CertifiedKey {
                cert: token_cert,
                signing_key: token_signing_key,
            } = rcgen::generate_simple_self_signed(vec!["provider.invalid".into()]).unwrap();
            let token_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![token_cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(token_signing_key.serialize_der())
                    .into(),
            )
            .unwrap();
            let seen = token_seen.clone();
            tokio::spawn(async move {
                let Ok((socket, _)) = token_origin_listener.accept().await else {
                    return;
                };
                let Ok(stream) = TlsAcceptor::from(Arc::new(token_tls)).accept(socket).await else {
                    return;
                };
                serve_refresh_response(stream, seen, None, None, None).await;
            });
            let token_origin_port_for_parent = token_origin_port;
            let rcgen::CertifiedKey { cert, signing_key } =
                rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let ca_path = root_path.join("parent-refresh-ca.pem");
            let mut trust = cert.pem();
            trust.push_str(&token_cert.pem());
            if let Some(origin_certificate) = origin_certificate.as_ref() {
                trust.push_str(origin_certificate);
            }
            std::fs::write(&ca_path, trust).unwrap();
            runtime_config.upstream_ca_file = Some(ca_path);
            runtime_config.parent_proxy = Some(format!("https://localhost:{token_port}"));
            let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
            )
            .unwrap();
            let seen = token_seen.clone();
            let parent_connects_for_task = parent_connects.clone();
            tokio::spawn(async move {
                let acceptor = TlsAcceptor::from(Arc::new(tls));
                while let Ok((socket, _)) = token_listener.accept().await {
                    let Ok(stream) = acceptor.accept(socket).await else {
                        continue;
                    };
                    serve_refresh_response(
                        stream,
                        seen.clone(),
                        Some(origin_port),
                        Some(parent_connects_for_task.clone()),
                        Some(token_origin_port_for_parent),
                    )
                    .await;
                }
            });
            format!("https://provider.invalid:{token_origin_port}/oauth/token")
        }
    };
    std::fs::write(
        root_path.join("policy.toml"),
        if matches!(route, LiveRefreshRoute::ParentTls) {
            bound_gateway_policy(origin_port).replace("127.0.0.1", "localhost")
        } else {
            bound_gateway_policy(origin_port)
        },
    )
    .unwrap();
    std::fs::write(root_path.join("data/credentials.key"), PASS).unwrap();
    let vault_path = root_path.join("data/credentials.enc");
    let vault = Vault::unlock(&vault_path, &Secret::new(PASS)).unwrap();
    let mut oauth = Credential::new(
        "simple-secret",
        "oauth2",
        Secret::new("synthetic-expired-access"),
    );
    oauth.refresh_token = Some(Secret::new("synthetic-refresh"));
    oauth.token_url = Some(token_url);
    oauth.client_id = Some("synthetic-client".into());
    oauth.client_secret = Some(Secret::new("synthetic-client-secret"));
    oauth.expires_at = Some("2020-01-01T00:00:00+00:00".into());
    vault.store(oauth).unwrap();
    let socket = root_path.join("alice.sock");
    let proxy = Proxy::start(runtime_config).await.unwrap();
    let view = wait_for_alice(&socket).await;
    let gateway_token = view["authorized"]["simple"]["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let response = if matches!(route, LiveRefreshRoute::ParentTls) {
        send_agent_with_scheme(&socket, origin_port, &gateway_token, "localhost", "https").await
    } else {
        send_agent(&socket, origin_port, &gateway_token, "127.0.0.1").await
    };
    status(&response, "200");
    tokio::time::timeout(Duration::from_secs(3), async {
        while origin_seen.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(origin_seen.lock().unwrap().len(), 1);
    assert_eq!(token_seen.lock().unwrap().len(), 1);
    let expected_refresh_line = match route {
        LiveRefreshRoute::ParentHttp => "POST http://provider.invalid/oauth/token HTTP/1.1",
        LiveRefreshRoute::DirectTls | LiveRefreshRoute::ParentTls => "POST /oauth/token HTTP/1.1",
    };
    assert_eq!(
        token_seen.lock().unwrap()[0]
            .split(|byte| *byte == b'\r')
            .next()
            .unwrap(),
        expected_refresh_line.as_bytes(),
    );
    assert!(
        origin_seen.lock().unwrap()[0]
            .windows(b"Authorization: Bearer synthetic-route-result".len())
            .any(|window| window == b"Authorization: Bearer synthetic-route-result")
    );
    if matches!(route, LiveRefreshRoute::ParentTls) {
        let connects = parent_connects.lock().unwrap();
        assert_eq!(connects.len(), 2);
        assert!(
            connects
                .iter()
                .any(|request| request.starts_with(b"CONNECT provider.invalid:"))
        );
        assert!(
            connects
                .iter()
                .any(|request| request.starts_with(b"CONNECT localhost:"))
        );
        assert!(origin_seen.lock().unwrap()[0].starts_with(b"GET /v1/value"));
    }
    proxy.shutdown().await;
    origin_task.abort();
}

#[tokio::test]
async fn oauth_refresh_live_invalid_expiry_and_http_failures_are_categorical() {
    run_live_refresh_response_case(
        200,
        br#"{"access_token":42}"#,
        "REFRESH_INVALID_RESPONSE",
        None,
        false,
        None,
    )
    .await;
    run_live_refresh_response_case(
        200,
        br#"{"access_token":"synthetic-new","expires_in":"never"}"#,
        "REFRESH_EXPIRY",
        None,
        false,
        None,
    )
    .await;
    run_live_refresh_response_case(
        401,
        br#"{"error":"invalid_grant","access_token":"synthetic-leaked"}"#,
        "REFRESH_INVALID_RESPONSE",
        None,
        false,
        None,
    )
    .await;
}

#[tokio::test]
async fn oauth_refresh_live_vault_save_and_unavailability_fail_before_injection() {
    run_live_refresh_response_case(
        200,
        br#"{"access_token":"synthetic-new","expires_in":3600}"#,
        "REFRESH_SAVE",
        Some(LiveVaultFailure::Save),
        false,
        None,
    )
    .await;
    run_live_refresh_response_case(
        200,
        br#"{"access_token":"synthetic-new","expires_in":3600}"#,
        "VAULT_UNAVAILABLE",
        Some(LiveVaultFailure::Unavailable),
        false,
        None,
    )
    .await;
}

#[tokio::test]
async fn oauth_refresh_live_activation_failure_blocks_before_injection() {
    run_live_refresh_response_case(
        200,
        br#"{"access_token":"synthetic-activation-failed","expires_in":3600}"#,
        "REFRESH_ACTIVATION",
        None,
        true,
        None,
    )
    .await;
}

#[tokio::test]
async fn oauth_refresh_live_distinct_candidates_rollback_after_shutdown() {
    let root = tempfile::tempdir().unwrap();
    let root_path = root.path();
    for directory in ["data", "builtin", "services"] {
        std::fs::create_dir_all(root_path.join(directory)).unwrap();
    }
    std::fs::write(root_path.join("admin-token"), b"operator-token").unwrap();
    std::fs::write(root_path.join("data/agent_token"), b"agent-token").unwrap();
    let refresh_service = |name: &str, host: &str| {
        SERVICE
            .replace("name: simple", &format!("name: {name}"))
            .replace("default_host: 127.0.0.1", &format!("default_host: {host}"))
            .replace(
                "allow_http: true",
                "allow_http: true\n  refresh_on_401: true",
            )
    };
    let origin_one = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_one_address = origin_one.local_addr().unwrap();
    let origin_one_port = origin_one_address.port();
    let (origin_two, origin_two_address) = test_owned_endpoint::bind().await;
    let origin_two_host = origin_two_address.ip().to_string();
    assert_ne!(
        origin_one_address.ip(),
        origin_two_address.ip(),
        "the two refresh services must remain distinct hosts"
    );
    let origin_two_port = origin_two_address.port();
    std::fs::write(
        root_path.join("services/one.yaml"),
        refresh_service("one", "127.0.0.1"),
    )
    .unwrap();
    std::fs::write(
        root_path.join("services/two.yaml"),
        refresh_service("two", &origin_two_host),
    )
    .unwrap();
    let origin_seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let origin_one_task = tokio::spawn(origin(origin_one, origin_seen.clone(), origin_one_port));
    let origin_two_task = tokio::spawn(origin(origin_two, origin_seen.clone(), origin_two_port));

    let token_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let token_port = token_listener.local_addr().unwrap().port();
    let token_seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let both_ready = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let token_task = tokio::spawn({
        let token_seen = token_seen.clone();
        let both_ready = both_ready.clone();
        let release = release.clone();
        async move {
            for _ in 0..2 {
                let Ok((mut stream, _)) = token_listener.accept().await else {
                    return;
                };
                let token_seen = token_seen.clone();
                let both_ready = both_ready.clone();
                let release = release.clone();
                tokio::spawn(async move {
                    let Some(request) = read_refresh_request(&mut stream).await else {
                        return;
                    };
                    let ready = {
                        let mut seen = token_seen.lock().unwrap();
                        seen.push(request);
                        seen.len() == 2
                    };
                    if ready {
                        both_ready.notify_one();
                    }
                    release.notified().await;
                    let response_body =
                        b"{\"access_token\":\"synthetic-shutdown-failed\",\"expires_in\":3600}";
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        response_body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.write_all(response_body).await;
                });
            }
        }
    });

    let policy = format!(
        r#"
[hosts."127.0.0.1"]
service = "one"

[hosts."127.0.0.1:{origin_one_port}"]
egress = "allow"

[hosts."{origin_two_host}"]
service = "two"

[hosts."{origin_two_address}"]
egress = "allow"

[hosts."*"]
egress = "deny"

[agents.alice]

[agents.bob]

[agents.alice.services.one]
capability = "reader"
token = "one-secret"

[agents.alice.services.two]
capability = "reader"
token = "two-secret"

[addons.credential_guard]
enabled = true
detection_level = "none"

[addons.credential_guard.settings]
use_default_credential_rules = false
standard_auth_headers = []

[addons.credential_guard.settings.entropy]
min_length = 1000
"#
    );
    std::fs::write(root_path.join("policy.toml"), policy).unwrap();
    std::fs::write(root_path.join("data/credentials.key"), PASS).unwrap();
    let vault_path = root_path.join("data/credentials.enc");
    let vault = Vault::unlock(&vault_path, &Secret::new(PASS)).unwrap();
    for (name, old, refresh) in [
        ("one-secret", "synthetic-one-old", "synthetic-one-refresh"),
        ("two-secret", "synthetic-two-old", "synthetic-two-refresh"),
    ] {
        let mut oauth = Credential::new(name, "oauth2", Secret::new(old));
        oauth.refresh_token = Some(Secret::new(refresh));
        oauth.token_url = Some(format!("http://127.0.0.1:{token_port}/oauth/token"));
        oauth.client_id = Some("synthetic-client".into());
        oauth.client_secret = Some(Secret::new("synthetic-client-secret"));
        oauth.expires_at = Some("2020-01-01T00:00:00+00:00".into());
        vault.store(oauth).unwrap();
    }

    let socket = root_path.join("alice.sock");
    let proxy = Proxy::start(config(root_path)).await.unwrap();
    let view = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let request = b"GET http://_safeyolo.proxy.internal/gateway/services HTTP/1.1\r\nHost: _safeyolo.proxy.internal\r\nAuthorization: Bearer agent-token\r\nConnection: close\r\n\r\n";
            let response = raw_http(&socket, request).await;
            if response.starts_with(b"HTTP/1.1 200") {
                let value: Value = serde_json::from_slice(body(&response)).unwrap();
                if value["authorized"]["one"]["token"].as_str().is_some()
                    && value["authorized"]["two"]["token"].as_str().is_some()
                {
                    return value;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let one_token = view["authorized"]["one"]["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let two_token = view["authorized"]["two"]["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let first = tokio::spawn({
        let socket = socket.clone();
        async move {
            let request = format!(
                "GET http://127.0.0.1:{origin_one_port}/v1/value HTTP/1.1\r\nHost: 127.0.0.1:{origin_one_port}\r\nAuthorization: Bearer {one_token}\r\nConnection: close\r\n\r\n"
            );
            raw_http_without_timeout(&socket, request.as_bytes()).await
        }
    });
    let second = tokio::spawn({
        let socket = socket.clone();
        async move {
            let request = format!(
                "GET http://{origin_two_address}/v1/value HTTP/1.1\r\nHost: {origin_two_address}\r\nAuthorization: Bearer {two_token}\r\nConnection: close\r\n\r\n"
            );
            raw_http_without_timeout(&socket, request.as_bytes()).await
        }
    });
    tokio::time::timeout(Duration::from_secs(3), both_ready.notified())
        .await
        .expect("both distinct refreshes did not reach provider");
    let shutdown = tokio::spawn(proxy.shutdown());
    tokio::task::yield_now().await;
    release.notify_waiters();
    let first_response = tokio::time::timeout(Duration::from_secs(3), first)
        .await
        .unwrap()
        .unwrap();
    let second_response = tokio::time::timeout(Duration::from_secs(3), second)
        .await
        .unwrap()
        .unwrap();
    status(&first_response, "503");
    status(&second_response, "503");
    assert!(String::from_utf8_lossy(&first_response).contains("REFRESH_ACTIVATION"));
    assert!(String::from_utf8_lossy(&second_response).contains("REFRESH_ACTIVATION"));
    assert!(origin_seen.lock().unwrap().is_empty());
    let (request_count, saw_one, saw_two) = {
        let requests = token_seen.lock().unwrap();
        (
            requests.len(),
            requests.iter().any(|request| {
                request
                    .windows(b"synthetic-one-refresh".len())
                    .any(|window| window == b"synthetic-one-refresh")
            }),
            requests.iter().any(|request| {
                request
                    .windows(b"synthetic-two-refresh".len())
                    .any(|window| window == b"synthetic-two-refresh")
            }),
        )
    };
    assert_eq!(request_count, 2);
    assert!(saw_one);
    assert!(saw_two);
    tokio::time::timeout(Duration::from_secs(3), shutdown)
        .await
        .expect("shutdown with two rejected candidates hung")
        .unwrap();
    let retained = Vault::unlock(&vault_path, &Secret::new(PASS)).unwrap();
    assert_eq!(
        retained
            .get("one-secret")
            .unwrap()
            .unwrap()
            .value
            .expose_secret(),
        "synthetic-one-old"
    );
    assert_eq!(
        retained
            .get("two-secret")
            .unwrap()
            .unwrap()
            .value
            .expose_secret(),
        "synthetic-two-old"
    );
    let events = std::fs::read_to_string(root_path.join("audit.jsonl")).unwrap();
    let audit = std::fs::read_to_string(root_path.join("audit.jsonl")).unwrap();
    assert_eq!(
        audit
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|row| row["event"] == "gateway.refresh_failed"
                && row["details"]["reason_code"] == "REFRESH_ACTIVATION")
            .count(),
        2
    );
    assert!(!events.contains("synthetic-shutdown-failed"));
    assert!(!audit.contains("synthetic-shutdown-failed"));
    origin_one_task.abort();
    origin_two_task.abort();
    token_task.abort();
}

#[tokio::test]
async fn oauth_refresh_live_held_send_and_body_phases_timeout() {
    tokio::time::pause();
    run_live_refresh_response_case(
        200,
        br#"{"access_token":"synthetic-handshake-timeout","expires_in":3600}"#,
        "REFRESH_TRANSPORT",
        None,
        false,
        Some(HeldRefreshPhase::BeforeRequest),
    )
    .await;
    run_live_refresh_response_case(
        200,
        br#"{"access_token":"synthetic-send-timeout","expires_in":3600}"#,
        "REFRESH_TRANSPORT",
        None,
        false,
        Some(HeldRefreshPhase::Send),
    )
    .await;
    // The provider's header write precedes the proxy's live socket read, so
    // advancing paused time here can outrun registration of the body timer.
    tokio::time::resume();
    run_live_refresh_response_case(
        200,
        br#"{"access_token":"synthetic-body-timeout","expires_in":3600}"#,
        "REFRESH_TRANSPORT",
        None,
        false,
        Some(HeldRefreshPhase::Body),
    )
    .await;
    tokio::time::pause();
    run_live_parent_timeout_case(HeldParentPhase::ParentTls).await;
    run_live_parent_timeout_case(HeldParentPhase::Connect).await;
    run_live_parent_timeout_case(HeldParentPhase::OriginTls).await;
}

#[tokio::test]
async fn oauth_refresh_live_stale_edit_delete_replace_and_adverse_generation() {
    for mutation in [
        LiveVaultMutation::Edit,
        LiveVaultMutation::Delete,
        LiveVaultMutation::Replace,
        LiveVaultMutation::AdverseGeneration,
    ] {
        run_live_superseded_case(mutation, Duration::from_secs(3)).await;
    }
}

#[tokio::test]
async fn oauth_refresh_live_malformed_empty_and_salt_change_fail_closed() {
    for mutation in [
        LiveVaultMutation::Malformed,
        LiveVaultMutation::Empty,
        LiveVaultMutation::SaltChanged,
    ] {
        // These adverse vault reads can exceed the short client budget while
        // the debug suite runs other integration tests in parallel.
        run_live_superseded_case(mutation, Duration::from_secs(10)).await;
    }
}

#[test]
fn native_live_vault_lock_unlock_and_d38_rollback_retain_external_state() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("vault.yaml.enc");
    let vault = Vault::unlock(&path, &Secret::new(PASS)).unwrap();
    vault
        .store(Credential::new(
            "simple-secret",
            "bearer",
            Secret::new("synthetic-original"),
        ))
        .unwrap();
    assert!(Vault::unlock(&path, &Secret::new("wrong-passphrase")).is_err());
    assert_eq!(
        Vault::unlock(&path, &Secret::new(PASS))
            .unwrap()
            .get("simple-secret")
            .unwrap()
            .unwrap()
            .value
            .expose_secret(),
        "synthetic-original"
    );

    let snapshot = vault.snapshot("simple-secret").unwrap().unwrap();
    let external = Vault::unlock(&path, &Secret::new(PASS)).unwrap();
    external
        .store(Credential::new(
            "simple-secret",
            "bearer",
            Secret::new("synthetic-external"),
        ))
        .unwrap();
    let mut activation_calls = 0;
    let activation = vault.store_with_activation(
        Credential::new("other-secret", "bearer", Secret::new("synthetic-unrelated")),
        |_| {
            activation_calls += 1;
            (activation_calls > 1).then_some(()).ok_or(())
        },
    );
    assert!(matches!(
        activation,
        Err(safeyolo_proxy::credentials::VaultError {
            kind: safeyolo_proxy::credentials::ErrorKind::Activation,
            ..
        })
    ));
    let attempted = vault.replace_if_current(
        &snapshot,
        Credential::new(
            "simple-secret",
            "bearer",
            Secret::new("synthetic-late-refresh"),
        ),
        |_| Ok(()),
    );
    assert!(!attempted.unwrap());
    assert_eq!(
        Vault::unlock(&path, &Secret::new(PASS))
            .unwrap()
            .get("simple-secret")
            .unwrap()
            .unwrap()
            .value
            .expose_secret(),
        "synthetic-external"
    );
}

#[tokio::test]
async fn oauth_refresh_live_follower_cancel_and_last_waiter_shutdown() {
    run_live_cancellation_case(false).await;
    run_live_cancellation_case(true).await;
}

#[tokio::test]
async fn oauth_refresh_live_direct_tls_and_parent_routes() {
    run_live_refresh_route_case(LiveRefreshRoute::DirectTls).await;
    run_live_refresh_route_case(LiveRefreshRoute::ParentHttp).await;
    run_live_refresh_route_case(LiveRefreshRoute::ParentTls).await;
}

#[tokio::test]
async fn simple_service_access_watcher_discovery_retry_and_isolation() {
    let root = tempfile::tempdir().unwrap();
    let root_path = root.path();
    for directory in ["data", "builtin", "services"] {
        std::fs::create_dir_all(root_path.join(directory)).unwrap();
    }
    std::fs::write(root_path.join("admin-token"), b"operator-token").unwrap();
    std::fs::write(root_path.join("data/agent_token"), b"agent-token").unwrap();
    std::fs::write(root_path.join("services/simple.yaml"), SERVICE).unwrap();
    std::fs::write(root_path.join("services/other.yaml"), OTHER_SERVICE).unwrap();
    std::fs::write(root_path.join("data/credentials.key"), PASS).unwrap();
    let vault_path = root_path.join("data/credentials.enc");
    let vault = Vault::unlock(&vault_path, &Secret::new(PASS)).unwrap();
    vault
        .store(Credential::new(
            "simple-secret",
            "bearer",
            Secret::new("exact-synthetic-origin-credential"),
        ))
        .unwrap();
    vault
        .store(Credential::new(
            "replacement-secret",
            "bearer",
            Secret::new("exact-synthetic-replacement-credential"),
        ))
        .unwrap();
    vault
        .store(Credential::new(
            "crlf-secret",
            "bearer",
            Secret::new("bad\r\nInjected: leaked"),
        ))
        .unwrap();

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let wrong_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wrong_port = wrong_listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let wrong_seen = Arc::new(Mutex::new(Vec::new()));
    let origin_task = tokio::spawn(origin(origin_listener, seen.clone(), origin_port));
    let wrong_origin_task = tokio::spawn(origin(wrong_listener, wrong_seen.clone(), origin_port));
    let mut policy = initial_policy(origin_port, true);
    policy.push_str(
        r#"

[agents.bob.services.other]
capability = "reader"
token = "other-secret"
"#,
    );
    std::fs::write(root_path.join("policy.toml"), policy).unwrap();

    let mut runtime_config = config(root_path);
    runtime_config.native_product = true;
    let mut proxy = Proxy::start(runtime_config).await.unwrap();
    let ready: Value =
        serde_json::from_slice(&std::fs::read(root_path.join("ready.json")).unwrap()).unwrap();
    let admin_port = ready["admin_port"].as_u64().unwrap() as u16;

    let access_body = br#"{"service":"simple","capability":"reader"}"#;
    let absent_token = raw_http(
        &root_path.join("alice.sock"),
        &request_access_with(None, access_body),
    )
    .await;
    status(&absent_token, "401");
    let bad_token = raw_http(
        &root_path.join("alice.sock"),
        &request_access_with(Some("wrong-agent-token"), access_body),
    )
    .await;
    status(&bad_token, "401");
    let forged_identity = raw_http(
        &root_path.join("alice.sock"),
        &request_access_with(
            Some("agent-token"),
            br#"{"agent":"bob","service":"simple","capability":"reader"}"#,
        ),
    )
    .await;
    status(&forged_identity, "202");
    assert_eq!(
        serde_json::from_slice::<Value>(body(&forged_identity)).unwrap()["agent"],
        "alice"
    );
    let unknown_service = raw_http(
        &root_path.join("alice.sock"),
        &request_access_with(
            Some("agent-token"),
            br#"{"service":"missing","capability":"reader"}"#,
        ),
    )
    .await;
    status(&unknown_service, "404");
    let unknown_capability = raw_http(
        &root_path.join("alice.sock"),
        &request_access_with(
            Some("agent-token"),
            br#"{"service":"simple","capability":"missing"}"#,
        ),
    )
    .await;
    status(&unknown_capability, "404");

    // The authenticated Agent API request is only pending; it creates no
    // binding and cannot reach the origin by itself.
    let pending = raw_http(&root_path.join("alice.sock"), &request_access()).await;
    status(&pending, "202");
    assert_eq!(
        serde_json::from_slice::<Value>(body(&pending)).unwrap()["status"],
        "pending"
    );
    assert!(seen.lock().unwrap().is_empty());

    let approval =
        approve_service_with_existing_consumer(root_path, &pending, "simple-secret").await;
    assert!(
        approval.status.success(),
        "operator approval failed: {}",
        String::from_utf8_lossy(&approval.stderr)
    );

    // Drive the same process-owned service/policy watcher as main.rs. The
    // test does not call a loader or publish a hand-built snapshot.
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let watcher = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => { proxy.shutdown().await; break; }
                _ = proxy.wait_for_service_catalog_check() => { let _ = proxy.reload_services_if_changed().await; }
                _ = proxy.wait_for_policy_check() => { let _ = proxy.reload_policy_if_changed().await; }
            }
        }
    });
    let alice_view = wait_for_alice(&root_path.join("alice.sock")).await;
    let gateway_token = alice_view["authorized"]["simple"]["token"]
        .as_str()
        .unwrap()
        .to_owned();

    let delivered = send_agent(
        &root_path.join("alice.sock"),
        origin_port,
        &gateway_token,
        "127.0.0.1",
    )
    .await;
    status(&delivered, "200");
    assert_eq!(body(&delivered), b"ok");
    tokio::time::timeout(Duration::from_secs(3), async {
        while seen.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let origin_request = seen.lock().unwrap()[0].clone();
    assert!(
        origin_request
            .windows(b"Authorization: Bearer exact-synthetic-origin-credential".len())
            .any(|window| window == b"Authorization: Bearer exact-synthetic-origin-credential")
    );
    assert!(
        !origin_request
            .windows(gateway_token.len())
            .any(|window| window == gateway_token.as_bytes())
    );
    assert!(
        origin_request
            .windows(b"/v1/value?sig=%252F".len())
            .any(|window| window == b"/v1/value?sig=%252F")
    );
    let post = send_agent_request(
        &root_path.join("alice.sock"),
        origin_port,
        &gateway_token,
        "127.0.0.1",
        "POST",
        "/v1/value?sig=%252F&body=%252F",
        b"signed-request-body",
    )
    .await;
    status(&post, "200");
    tokio::time::timeout(Duration::from_secs(3), async {
        while seen.lock().unwrap().len() < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let post_request = seen.lock().unwrap()[1].clone();
    assert!(post_request.ends_with(b"signed-request-body"));
    assert!(
        post_request
            .windows(b"/v1/value?sig=%252F&body=%252F".len())
            .any(|window| window == b"/v1/value?sig=%252F&body=%252F")
    );

    // Reauthorizing the same binding retains its token. The native admin
    // response publishes the policy before we inspect the resulting view.
    let unchanged = admin_http(admin_port, &replace_service_request("simple-secret")).await;
    status(&unchanged, "200");
    let unchanged_view = wait_for_alice(&root_path.join("alice.sock")).await;
    assert_eq!(
        unchanged_view["authorized"]["simple"]["token"],
        gateway_token
    );

    // A distinct credential binding rotates the token and rejects the old one.
    // A resolved canonical approval cannot be replayed to perform that edit.
    let replacement_response =
        admin_http(admin_port, &replace_service_request("replacement-secret")).await;
    status(&replacement_response, "200");
    let replacement_view =
        wait_for_alice_token_change(&root_path.join("alice.sock"), &gateway_token).await;
    let replacement_token = replacement_view["authorized"]["simple"]["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let stale_replacement = send_agent(
        &root_path.join("alice.sock"),
        origin_port,
        &gateway_token,
        "127.0.0.1",
    )
    .await;
    status(&stale_replacement, "403");
    assert_eq!(seen.lock().unwrap().len(), 2);
    let current_replacement = send_agent(
        &root_path.join("alice.sock"),
        origin_port,
        &replacement_token,
        "127.0.0.1",
    )
    .await;
    status(&current_replacement, "200");
    tokio::time::timeout(Duration::from_secs(3), async {
        while seen.lock().unwrap().len() < 3 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let replacement_request = seen.lock().unwrap()[2].clone();
    assert!(replacement_request
        .windows(b"Authorization: Bearer exact-synthetic-replacement-credential".len())
        .any(|window| window == b"Authorization: Bearer exact-synthetic-replacement-credential"));
    assert!(
        !replacement_request
            .windows(replacement_token.len())
            .any(|window| window == replacement_token.as_bytes())
    );
    let wrong_method = send_agent_request(
        &root_path.join("alice.sock"),
        origin_port,
        &replacement_token,
        "127.0.0.1",
        "PUT",
        "/v1/value?sig=%252F",
        b"",
    )
    .await;
    status(&wrong_method, "403");
    let wrong_path = send_agent_request(
        &root_path.join("alice.sock"),
        origin_port,
        &replacement_token,
        "127.0.0.1",
        "GET",
        "/v1/private?sig=%252F",
        b"",
    )
    .await;
    status(&wrong_path, "403");
    assert_eq!(seen.lock().unwrap().len(), 3);

    // A credential value containing CRLF is rejected at the native header
    // boundary. The response is generic and the controlled origin receives
    // neither the malformed value nor a partially injected request.
    let crlf_response = admin_http(admin_port, &replace_service_request("crlf-secret")).await;
    status(&crlf_response, "200");
    let crlf_view =
        wait_for_alice_token_change(&root_path.join("alice.sock"), &replacement_token).await;
    let crlf_token = crlf_view["authorized"]["simple"]["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let crlf_delivery = send_agent(
        &root_path.join("alice.sock"),
        origin_port,
        &crlf_token,
        "127.0.0.1",
    )
    .await;
    status(&crlf_delivery, "503");
    assert_eq!(seen.lock().unwrap().len(), 3);
    let crlf_body = String::from_utf8_lossy(body(&crlf_delivery));
    assert!(!crlf_body.contains("bad") && !crlf_body.contains("Injected"));

    // Restore the usable vault reference through the same operator edit and
    // watcher before exercising transport policy controls.
    let restored_response = admin_http(admin_port, &replace_service_request("simple-secret")).await;
    status(&restored_response, "200");
    let restored_view =
        wait_for_alice_token_change(&root_path.join("alice.sock"), &crlf_token).await;
    let restored_token = restored_view["authorized"]["simple"]["token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Service auth refuses ordinary HTTP by default and emits a redirect. The
    // explicit allow_http service setting above is the positive control.
    tokio::time::sleep(Duration::from_millis(25)).await;
    std::fs::write(
        root_path.join("services/simple.yaml"),
        SERVICE.replace("allow_http: true", "allow_http: false"),
    )
    .unwrap();
    let refusal_view =
        wait_for_alice_token_change(&root_path.join("alice.sock"), &restored_token).await;
    let refusal_token = refusal_view["authorized"]["simple"]["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let refusal = send_agent(
        &root_path.join("alice.sock"),
        origin_port,
        &refusal_token,
        "127.0.0.1",
    )
    .await;
    status(&refusal, "301");
    let refusal_text = String::from_utf8_lossy(&refusal);
    assert!(
        refusal_text.contains(&format!(
            "location: https://127.0.0.1:{origin_port}/v1/value?sig=%252F"
        )),
        "unexpected HTTP refusal response: {refusal_text}"
    );
    assert_eq!(seen.lock().unwrap().len(), 3);

    tokio::time::sleep(Duration::from_millis(25)).await;
    std::fs::write(root_path.join("services/simple.yaml"), SERVICE).unwrap();
    let restored_service_view =
        wait_for_alice_token_change(&root_path.join("alice.sock"), &refusal_token).await;
    let current_token = restored_service_view["authorized"]["simple"]["token"]
        .as_str()
        .unwrap()
        .to_owned();

    // A client-followed redirect cannot carry the selected credential to a
    // different authority. The first hop reaches the controlled origin; the
    // second hop is rejected before the origin can observe it.
    let redirect = send_agent_request(
        &root_path.join("alice.sock"),
        origin_port,
        &current_token,
        "127.0.0.1",
        "GET",
        "/v1/redirect?next=%252F",
        b"",
    )
    .await;
    status(&redirect, "302");
    let redirect_text = String::from_utf8_lossy(&redirect);
    assert!(
        redirect_text.contains(&format!(
            "Location: http://127.0.0.2:{origin_port}/evil?next=%252F"
        )),
        "unexpected origin redirect response: {redirect_text}"
    );
    tokio::time::timeout(Duration::from_secs(3), async {
        while seen.lock().unwrap().len() < 4 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let followed =
        follow_origin_redirect(&root_path.join("alice.sock"), &redirect, &current_token).await;
    status(&followed, "403");
    assert_eq!(seen.lock().unwrap().len(), 4);

    // Port is part of the existing network policy. A live second listener on
    // the same allowed host is denied before gateway injection, and therefore
    // observes no request or credential. The gateway adds no port policy.
    let wrong_port_response = send_agent(
        &root_path.join("alice.sock"),
        wrong_port,
        &current_token,
        "127.0.0.1",
    )
    .await;
    status(&wrong_port_response, "403");
    let wrong_port_request_id = response_header(&wrong_port_response, "x-safeyolo-request-id")
        .expect("network denial must be correlated");
    assert_eq!(seen.lock().unwrap().len(), 4);
    assert!(wrong_seen.lock().unwrap().is_empty());

    // Trusted Bob cannot reuse Alice's published token. A destination outside
    // the service host map is rejected before the controlled origin sees it.
    let bob = send_agent(
        &root_path.join("bob.sock"),
        origin_port,
        &gateway_token,
        "127.0.0.1",
    )
    .await;
    status(&bob, "403");
    let wrong_destination = send_agent(
        &root_path.join("alice.sock"),
        origin_port,
        &gateway_token,
        "127.0.0.2",
    )
    .await;
    status(&wrong_destination, "403");
    assert_eq!(seen.lock().unwrap().len(), 4);
    let bob_view_request = b"GET http://_safeyolo.proxy.internal/gateway/services HTTP/1.1\r\nHost: _safeyolo.proxy.internal\r\nAuthorization: Bearer agent-token\r\nConnection: close\r\n\r\n";
    let bob_view = raw_http(&root_path.join("bob.sock"), bob_view_request).await;
    status(&bob_view, "200");
    let bob_services: Value = serde_json::from_slice(body(&bob_view)).unwrap();
    assert!(
        bob_services["authorized"]["other"]["token"]
            .as_str()
            .is_some_and(|token| !token.is_empty())
    );

    // Remove the binding through the retained native operator consumer. The
    // response is durable first; the process-owned watcher then publishes the
    // complete replacement snapshot.
    let revoke = admin_http(
        admin_port,
        b"DELETE /admin/agents/alice/services/simple HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer operator-token\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    status(&revoke, "200");
    let revoke_body: Value = serde_json::from_slice(body(&revoke)).unwrap();
    assert_eq!(revoke_body["status"], "revoked");
    assert_eq!(revoke_body["agent"], "alice");
    assert_eq!(revoke_body["service"], "simple");
    assert!(vault.get("simple-secret").unwrap().is_some());
    let revoke_event = wait_for_audit_event(
        &root_path.join("audit.jsonl"),
        "admin.agent_service_revoked",
    )
    .await;
    assert_eq!(revoke_event["details"]["agent"], "alice");
    assert_eq!(revoke_event["details"]["service"], "simple");
    tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let response = raw_http(&root_path.join("alice.sock"), bob_view_request).await;
            if response.starts_with(b"HTTP/1.1 200") {
                let value: Value = serde_json::from_slice(body(&response)).unwrap();
                if value["authorized"] == serde_json::json!({}) {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    let bob_after_revoke = raw_http(&root_path.join("bob.sock"), bob_view_request).await;
    status(&bob_after_revoke, "200");
    let bob_services: Value = serde_json::from_slice(body(&bob_after_revoke)).unwrap();
    assert!(
        bob_services["authorized"]["other"]["token"]
            .as_str()
            .is_some_and(|token| !token.is_empty())
    );
    let stale = send_agent(
        &root_path.join("alice.sock"),
        origin_port,
        &gateway_token,
        "127.0.0.1",
    )
    .await;
    status(&stale, "403");
    assert_eq!(seen.lock().unwrap().len(), 4);

    let _ = stop_tx.send(());
    watcher.await.unwrap();
    let audit = std::fs::read_to_string(root_path.join("audit.jsonl")).unwrap();
    let events = std::fs::read_to_string(root_path.join("audit.jsonl")).unwrap();
    let event_rows: Vec<Value> = events
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(event_rows.iter().any(|row| {
        row["event"] == "security.network_guard.evaluated"
            && row["request_id"] == wrong_port_request_id
            && row["details"]["port"] == wrong_port
            && row["details"]["outcome"] == "blocked"
    }));
    assert!(!event_rows.iter().any(|row| {
        row["event"] == "gateway.evaluated" && row["request_id"] == wrong_port_request_id
    }));
    assert!(audit.contains("gateway.request_access"));
    assert!(audit.contains("gateway.allow"));
    assert!(!audit.contains("exact-synthetic-origin-credential"));
    assert!(!audit.contains("bad\r\nInjected: leaked"));
    assert!(!events.contains("exact-synthetic-origin-credential"));
    assert!(!events.contains("bad\r\nInjected: leaked"));
    for token in [
        &gateway_token,
        &replacement_token,
        &crlf_token,
        &restored_token,
        &refusal_token,
        &current_token,
    ] {
        assert!(!audit.contains(token));
        assert!(!events.contains(token));
    }
    origin_task.abort();
    wrong_origin_task.abort();
}

/// The gateway's expired OAuth path is exercised through the real UDS listener,
/// watcher publication and two controlled TCP origins. The token endpoint is
/// intentionally delayed so the second request must join the first flight.
async fn run_oauth_refresh_reaches_origin_once_and_shared_flight_reuses_token(
    token_wait: Duration,
    hold_before_reload: Duration,
    release_provider: bool,
) {
    let activity_id = ACTIVITY_EVIDENCE_SEQUENCE.fetch_add(1, Ordering::SeqCst);
    let root = tempfile::tempdir().unwrap();
    let root_path = root.path();
    for directory in ["data", "builtin", "services"] {
        std::fs::create_dir_all(root_path.join(directory)).unwrap();
    }
    std::fs::write(root_path.join("admin-token"), b"operator-token").unwrap();
    std::fs::write(root_path.join("data/agent_token"), b"agent-token").unwrap();
    std::fs::write(
        root_path.join("services/simple.yaml"),
        SERVICE.replace(
            "allow_http: true",
            "allow_http: true\n  refresh_on_401: true",
        ),
    )
    .unwrap();

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let token_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let token_port = token_listener.local_addr().unwrap().port();
    let origin_seen = Arc::new(Mutex::new(Vec::new()));
    let origin_task = tokio::spawn(origin(origin_listener, origin_seen.clone(), origin_port));
    let token_seen = Arc::new(Mutex::new(Vec::new()));
    let token_ready = Arc::new(Notify::new());
    let token_release = Arc::new(Notify::new());
    let token_task = tokio::spawn({
        let token_seen = token_seen.clone();
        let token_ready = token_ready.clone();
        let token_release = token_release.clone();
        async move {
            loop {
                let Ok((mut stream, _)) = token_listener.accept().await else {
                    return;
                };
                let token_seen = token_seen.clone();
                let token_ready = token_ready.clone();
                let token_release = token_release.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buffer = [0_u8; 4096];
                    loop {
                        let Ok(size) = stream.read(&mut buffer).await else {
                            return;
                        };
                        if size == 0 {
                            return;
                        }
                        request.extend_from_slice(&buffer[..size]);
                        let Some(split) =
                            request.windows(4).position(|window| window == b"\r\n\r\n")
                        else {
                            continue;
                        };
                        let length = std::str::from_utf8(&request[..split])
                            .ok()
                            .and_then(|headers| {
                                headers.lines().find_map(|line| {
                                    let (name, value) = line.split_once(':')?;
                                    name.eq_ignore_ascii_case("content-length")
                                        .then(|| value.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                            })
                            .unwrap_or(0);
                        if request.len() >= split + 4 + length {
                            break;
                        }
                    }
                    token_seen.lock().unwrap().push(request);
                    token_ready.notify_one();
                    // Hold the response until the test has observed a follower
                    // on the reloaded Runtime. This is a release latch rather
                    // than a scheduler sleep, so one POST and shared ownership
                    // are deterministic.
                    token_release.notified().await;
                    let body =
                        br#"{"access_token":"synthetic-refreshed-access","expires_in":3600}"#;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.write_all(body).await;
                });
            }
        }
    });

    std::fs::write(
        root_path.join("policy.toml"),
        initial_policy(origin_port, true),
    )
    .unwrap();
    std::fs::write(root_path.join("data/credentials.key"), PASS).unwrap();
    let vault_path = root_path.join("data/credentials.enc");
    let vault = Vault::unlock(&vault_path, &Secret::new(PASS)).unwrap();
    let mut oauth = Credential::new(
        "simple-secret",
        "oauth2",
        Secret::new("synthetic-expired-access"),
    );
    oauth.refresh_token = Some(Secret::new("synthetic-refresh"));
    oauth.token_url = Some(format!("http://127.0.0.1:{token_port}/oauth/token"));
    oauth.client_id = Some("synthetic-client".into());
    oauth.client_secret = Some(Secret::new("synthetic-client-secret"));
    oauth.expires_at = Some("2099-01-01T00:00:00+00:00".into());
    vault.store(oauth.clone()).unwrap();

    let socket = root_path.join("alice.sock");
    let mut runtime_config = config(root_path);
    runtime_config.native_product = true;
    let mut proxy = Proxy::start(runtime_config.clone()).await.unwrap();
    let ready: Value =
        serde_json::from_slice(&std::fs::read(root_path.join("ready.json")).unwrap()).unwrap();
    let admin_port = ready["admin_port"].as_u64().unwrap() as u16;
    let pending = raw_http(&socket, &request_access()).await;
    status(&pending, "202");
    let approval_started = Instant::now();
    let approval =
        approve_service_with_existing_consumer(root_path, &pending, "simple-secret").await;
    let approval_elapsed = approval_started.elapsed();
    assert!(
        approval.status.success(),
        "{}",
        String::from_utf8_lossy(&approval.stderr)
    );

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let (reload_tx, mut reload_rx) =
        mpsc::unbounded_channel::<oneshot::Sender<Result<(), String>>>();
    let reload_config = runtime_config.clone();
    let watcher = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => { proxy.shutdown().await; break; }
                Some(done) = reload_rx.recv() => {
                    let result = proxy.reload(reload_config.clone()).await.map_err(|error| error.to_string());
                    let _ = done.send(result);
                }
                _ = proxy.wait_for_service_catalog_check() => { let _ = proxy.reload_services_if_changed().await; }
                _ = proxy.wait_for_policy_check() => { let _ = proxy.reload_policy_if_changed().await; }
            }
        }
    });
    let view = wait_for_alice(&socket).await;
    let gateway_token = view["authorized"]["simple"]["token"]
        .as_str()
        .unwrap()
        .to_owned();

    let current = send_agent(&socket, origin_port, &gateway_token, "127.0.0.1").await;
    status(&current, "200");
    tokio::time::timeout(Duration::from_secs(3), async {
        while origin_seen.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert!(token_seen.lock().unwrap().is_empty());
    assert!(
        origin_seen.lock().unwrap()[0]
            .windows(b"Authorization: Bearer synthetic-expired-access".len())
            .any(|window| window == b"Authorization: Bearer synthetic-expired-access")
    );

    // An external vault edit is picked up at the native request boundary. The
    // same process then takes the refresh path for the next pair of requests.
    oauth.expires_at = Some("2020-01-01T00:00:00+00:00".into());
    vault.store(oauth).unwrap();

    let mut first = tokio::spawn({
        let socket = socket.clone();
        let gateway_token = gateway_token.clone();
        async move { send_held_agent(&socket, origin_port, &gateway_token, "127.0.0.1").await }
    });
    if tokio::time::timeout(token_wait, token_ready.notified())
        .await
        .is_err()
    {
        eprintln!(
            "token request timed out; events: {}",
            std::fs::read_to_string(root_path.join("audit.jsonl")).unwrap_or_default()
        );
        eprintln!("token rows: {:?}", token_seen.lock().unwrap());
        panic!("token endpoint was not reached");
    }

    // Keep the token endpoint held while independent native traffic and an
    // authenticated operator read are both active. These health requests use
    // the existing agent client and do not join the OAuth flight, so they
    // expose a global executor/lock starvation defect if one exists.
    let health_request = b"GET http://_safeyolo.proxy.internal/health HTTP/1.1\r\nHost: _safeyolo.proxy.internal\r\nAuthorization: Bearer agent-token\r\nConnection: close\r\n\r\n";
    let health_tasks: Vec<_> = (0..8)
        .map(|_| {
            let socket = socket.clone();
            tokio::spawn(async move {
                let started = Instant::now();
                let response = raw_http(&socket, health_request).await;
                (started.elapsed(), response)
            })
        })
        .collect();
    let admin_started = Instant::now();
    let admin_task = tokio::spawn(async move {
        let response = admin_http(
            admin_port,
            b"GET /stats HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer operator-token\r\nConnection: close\r\n\r\n",
        )
        .await;
        (admin_started.elapsed(), response)
    });
    let mut health_latencies = Vec::with_capacity(health_tasks.len());
    let mut health_completed = 0;
    for task in health_tasks {
        let (elapsed, response) = task.await.unwrap();
        status(&response, "200");
        assert!(String::from_utf8_lossy(body(&response)).contains("agent_api"));
        health_latencies.push(elapsed);
        health_completed += 1;
    }
    let (admin_elapsed, admin_response) = admin_task.await.unwrap();
    status(&admin_response, "200");
    assert!(!body(&admin_response).is_empty());
    assert_eq!(token_seen.lock().unwrap().len(), 1);

    tokio::time::sleep(hold_before_reload).await;

    let (reload_done, reload_result) = oneshot::channel::<Result<(), String>>();
    reload_tx.send(reload_done).unwrap();
    tokio::time::timeout(Duration::from_secs(3), reload_result)
        .await
        .expect("reload did not finish while OAuth refresh was held")
        .unwrap()
        .unwrap();
    let reloaded_view = wait_for_alice(&socket).await;
    let reloaded_token = reloaded_view["authorized"]["simple"]["token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(reloaded_token, gateway_token);
    let gateway_token = reloaded_token;
    let mut second = tokio::spawn({
        let socket = socket.clone();
        let gateway_token = gateway_token.clone();
        async move { send_held_agent(&socket, origin_port, &gateway_token, "127.0.0.1").await }
    });
    let follower_observed = tokio::time::timeout(
        Duration::from_secs(3),
        wait_for_gateway_outcome(&root_path.join("audit.jsonl"), "refresh_follower"),
    )
    .await;
    assert!(
        !first.is_finished(),
        "leader finished before provider release"
    );
    assert!(
        !second.is_finished(),
        "follower finished before provider release"
    );
    assert_eq!(origin_seen.lock().unwrap().len(), 1);
    assert_eq!(token_seen.lock().unwrap().len(), 1);
    if release_provider {
        token_release.notify_one();
    }
    assert!(
        follower_observed.is_ok(),
        "follower did not join shared flight; events: {}",
        std::fs::read_to_string(root_path.join("audit.jsonl")).unwrap_or_default()
    );
    let responses = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(&mut first, &mut second)
    })
    .await;
    if responses.is_err() {
        first.abort();
        second.abort();
        let _ = stop_tx.send(());
        watcher.await.unwrap();
        origin_task.abort();
        token_task.abort();
        panic!("held OAuth requests exceeded the response deadline");
    }
    let (first, second) = responses.unwrap();
    let first = first.unwrap();
    let second = second.unwrap();
    status(&first, "200");
    status(&second, "200");
    assert_eq!(body(&first), b"ok");
    assert_eq!(body(&second), b"ok");
    tokio::time::timeout(Duration::from_secs(3), async {
        while origin_seen.lock().unwrap().len() < 3 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(token_seen.lock().unwrap().len(), 1);
    assert!(
        token_seen.lock().unwrap()[0]
            .windows(b"refresh_token=synthetic-refresh".len())
            .any(|window| window == b"refresh_token=synthetic-refresh")
    );
    {
        let requests = origin_seen.lock().unwrap();
        assert!(requests[1..].iter().all(|request| {
            request
                .windows(b"Authorization: Bearer synthetic-refreshed-access".len())
                .any(|window| window == b"Authorization: Bearer synthetic-refreshed-access")
        }));
    }

    // The accepted expiry is persisted in the encrypted vault. A later request
    // is current-token delivery and cannot contact the token endpoint again.
    let third = send_agent(&socket, origin_port, &gateway_token, "127.0.0.1").await;
    status(&third, "200");
    tokio::time::timeout(Duration::from_secs(3), async {
        while origin_seen.lock().unwrap().len() < 4 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(token_seen.lock().unwrap().len(), 1);
    let reopened = Vault::unlock(&vault_path, &Secret::new(PASS)).unwrap();
    assert_eq!(
        reopened
            .get("simple-secret")
            .unwrap()
            .unwrap()
            .value
            .expose_secret(),
        "synthetic-refreshed-access"
    );

    let _ = stop_tx.send(());
    watcher.await.unwrap();
    proxy = Proxy::start(runtime_config).await.unwrap();
    let restarted_view = wait_for_alice(&socket).await;
    let restarted_token = restarted_view["authorized"]["simple"]["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let stale = send_agent(&socket, origin_port, &gateway_token, "127.0.0.1").await;
    status(&stale, "403");
    let after_restart = send_agent(&socket, origin_port, &restarted_token, "127.0.0.1").await;
    status(&after_restart, "200");
    tokio::time::timeout(Duration::from_secs(3), async {
        while origin_seen.lock().unwrap().len() < 5 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(token_seen.lock().unwrap().len(), 1);
    proxy.shutdown().await;
    let audit_text = std::fs::read_to_string(root_path.join("audit.jsonl")).unwrap_or_default();
    let audit_rows: Vec<Value> = audit_text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let event_count = |name: &str| audit_rows.iter().filter(|row| row["event"] == name).count();
    let evidence = json!({
        "workload": "service-access-oauth-refresh-approval-under-native-traffic",
        "backend": ready["backend"],
        "instance_id": ready["instance_id"],
        "service_request_access_event_count": event_count("gateway.request_access"),
        "service_authorized_event_count": event_count("admin.agent_service_authorized"),
        "approval_event_count": event_count("gateway.allow"),
        "refresh_follower_event_count": audit_rows.iter().filter(|row|
            row["event"] == "gateway.evaluated" && row["details"]["outcome"] == "refresh_follower"
        ).count(),
        "oauth_token_requests": token_seen.lock().unwrap().len(),
        "oauth_refresh_held_during_controls": true,
        "service_approval_and_authorization_elapsed_ms": approval_elapsed.as_secs_f64() * 1000.0,
        "ordinary_health_requests": 8,
        "ordinary_health_completed": health_completed,
        "ordinary_health_failed": 8 - health_completed,
        "ordinary_health_max_elapsed_ms": health_latencies.iter().map(|value| value.as_secs_f64() * 1000.0).fold(0.0_f64, f64::max),
        "admin_stats_status": 200,
        "admin_stats_elapsed_ms": admin_elapsed.as_secs_f64() * 1000.0,
        "admin_completed_while_refresh_held": true,
        "origin_requests_after_refresh": origin_seen.lock().unwrap().len(),
        "native_provenance": {
            "readiness_backend": ready["backend"],
            "temporary_policy_adapter": false,
            "native_proxy_test": true,
        },
        "limits": [
            "One bounded Linux process with eight short health requests and one authenticated /stats operation held behind one synthetic OAuth token response.",
            "This records responsiveness and activity provenance; it does not claim long-duration growth, WS/CONNECT/SSH, OOM, or non-Linux coverage.",
        ],
    });
    println!("service-639 activity observation: {evidence}");
    let evidence_path = std::env::var_os("SAFEYOLO_639_ACTIVITY_EVIDENCE_DIR")
        .map(|directory| {
            std::path::PathBuf::from(directory).join(format!("activity-{activity_id}.json"))
        })
        .or_else(|| {
            std::env::var_os("SAFEYOLO_639_ACTIVITY_EVIDENCE").map(std::path::PathBuf::from)
        });
    if let Some(path) = evidence_path {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, serde_json::to_vec_pretty(&evidence).unwrap()).unwrap();
    }
    origin_task.abort();
    token_task.abort();
}

#[tokio::test]
async fn native_subscription_json_renewal_and_account_headers_reach_only_the_origin() {
    use safeyolo_proxy::credentials::SubscriptionClient;
    for client in [SubscriptionClient::Codex, SubscriptionClient::Claude] {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        for directory in ["data", "builtin", "services"] {
            std::fs::create_dir_all(root.join(directory)).unwrap();
        }
        std::fs::write(root.join("admin-token"), "operator-token").unwrap();
        std::fs::write(root.join("data/agent_token"), "agent-token").unwrap();
        std::fs::write(root.join("data/credentials.key"), PASS).unwrap();
        std::fs::write(
            root.join("services/simple.yaml"),
            SERVICE.replace(
                "allow_http: true",
                "allow_http: true\n  refresh_on_401: true",
            ),
        )
        .unwrap();
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin_listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let origin_task = tokio::spawn(origin(origin_listener, seen.clone(), origin_port));
        let refresh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let refresh_port = refresh_listener.local_addr().unwrap().port();
        let refresh_task = tokio::spawn(async move {
            let (mut stream, _) = refresh_listener.accept().await.unwrap();
            let request = read_refresh_request(&mut stream).await.unwrap();
            let payload = br#"{"access_token":"synthetic-native-renewed","refresh_token":"synthetic-native-rotated","expires_in":3600}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
            stream.write_all(payload).await.unwrap();
            request
        });
        let policy = detected_credential_policy(origin_port)
            + "\n[agents.alice.services.simple]\ncapability='reader'\ntoken='simple-secret'\n";
        std::fs::write(root.join("policy.toml"), &policy).unwrap();
        let vault = Vault::unlock(root.join("data/credentials.enc"), &Secret::new(PASS)).unwrap();
        let mut record = Credential::new(
            "simple-secret",
            "oauth2",
            Secret::new("synthetic-native-original"),
        );
        record.subscription_client = Some(client);
        record.chatgpt_account_id = Some("host-selected-account".into());
        record.refresh_scope = Some("user:inference".into());
        record.refresh_token = Some(Secret::new("synthetic-native-refresh"));
        record.token_url = Some(format!("http://127.0.0.1:{refresh_port}/token"));
        record.client_id = Some("native-client".into());
        record.expires_at = Some("2099-01-01T00:00:00Z".into());
        vault.store(record.clone()).unwrap();
        let mut configuration = config(root);
        configuration.native_product = true;
        let mut proxy = Proxy::start(configuration).await.unwrap();
        let socket = root.join("alice.sock");
        let view = wait_for_alice(&socket).await;
        let token = view["authorized"]["simple"]["token"].as_str().unwrap();
        let request = agent_request_with_scheme_and_headers(
            origin_port,
            token,
            "127.0.0.1",
            "http",
            "ChatGPT-Account-ID: guest-selected-account\r\n",
        );
        let first = raw_http(&socket, request.as_bytes()).await;
        status(&first, "200");
        record.expires_at = Some("2020-01-01T00:00:00Z".into());
        vault.store(record).unwrap();
        let renewed = raw_http(&socket, request.as_bytes()).await;
        status(&renewed, "200");
        let after = raw_http(&socket, request.as_bytes()).await;
        status(&after, "200");
        let raw_refresh = refresh_task.await.unwrap();
        let head = String::from_utf8_lossy(&raw_refresh).to_ascii_lowercase();
        assert!(head.contains("content-type: application/json"));
        let refresh: Value = serde_json::from_slice(body(&raw_refresh)).unwrap();
        assert_eq!(
            refresh,
            json!({"grant_type":"refresh_token", "refresh_token":"synthetic-native-refresh", "client_id":"native-client", "scope":"user:inference"})
        );
        {
            let requests = seen.lock().unwrap();
            assert_eq!(requests.len(), 3);
            for request in requests.iter() {
                let head = String::from_utf8_lossy(request).to_ascii_lowercase();
                if client == SubscriptionClient::Codex {
                    assert!(head.contains("chatgpt-account-id: host-selected-account"));
                    assert!(!head.contains("guest-selected-account"));
                } else {
                    assert!(head.contains("chatgpt-account-id: guest-selected-account"));
                }
            }
            assert!(String::from_utf8_lossy(&requests[0]).contains("synthetic-native-original"));
            assert!(requests[1..].iter().all(|request| {
                String::from_utf8_lossy(request).contains("synthetic-native-renewed")
            }));
        }
        for response in [first, renewed, after] {
            for secret in [
                "synthetic-native-original",
                "synthetic-native-renewed",
                "synthetic-native-refresh",
                "synthetic-native-rotated",
            ] {
                assert!(
                    !response
                        .windows(secret.len())
                        .any(|value| value == secret.as_bytes())
                );
            }
        }
        let saved = vault.get("simple-secret").unwrap().unwrap();
        // This reader reloads the host's persisted replacement explicitly.
        vault.reload().unwrap();
        let replacement = vault.get("simple-secret").unwrap().unwrap();
        assert_ne!(
            saved.value.expose_secret(),
            replacement.value.expose_secret()
        );
        assert_eq!(
            replacement.refresh_token.unwrap().expose_secret(),
            "synthetic-native-rotated"
        );
        // Recognition belongs only to the gateway's selected replacement.
        // The same value without imported subscription metadata retains the
        // existing ordinary service-credential prompt.
        let mut ordinary = vault.get("simple-secret").unwrap().unwrap();
        ordinary.subscription_client = None;
        vault.store(ordinary.clone()).unwrap();
        let response = raw_http(&socket, request.as_bytes()).await;
        status(&response, "428");
        assert_eq!(seen.lock().unwrap().len(), 3);
        ordinary.subscription_client = Some(client);
        vault.store(ordinary).unwrap();
        // An extra client-supplied credential still needs its own permission.
        let unrelated = request.replace(
            "\r\n\r\n",
            "\r\nAuthorization: Bearer unselected-client-credential\r\n\r\n",
        );
        let response = raw_http(&socket, unrelated.as_bytes()).await;
        status(&response, "428");
        assert_eq!(seen.lock().unwrap().len(), 3);
        // Explicit operator credential rules remain authoritative, including
        // a deliberate prompt. No vault or shared permission is changed.
        for (effect, expected) in [("deny", "403"), ("prompt", "428")] {
            std::fs::write(
                root.join("policy.toml"),
                format!("{policy}\n[[hosts.\"127.0.0.1\".rules]]\naction='credential:use'\nresource='127.0.0.1/*'\neffect='{effect}'\ncondition={{credential='unknown:*'}}\n"),
            ).unwrap();
            assert!(proxy.reload_policy_if_changed().await.unwrap());
            let view = wait_for_alice(&socket).await;
            let token = view["authorized"]["simple"]["token"].as_str().unwrap();
            let response = send_agent(&socket, origin_port, token, "127.0.0.1").await;
            status(&response, expected);
            assert!(String::from_utf8_lossy(&response).contains("credential-guard"));
            assert_eq!(seen.lock().unwrap().len(), 3);
        }
        proxy.shutdown().await;
        origin_task.abort();
    }
}

#[tokio::test]
async fn oauth_refresh_reaches_origin_once_and_shared_flight_reuses_token() {
    run_oauth_refresh_reaches_origin_once_and_shared_flight_reuses_token(
        Duration::from_secs(2),
        Duration::ZERO,
        true,
    )
    .await;
}

/// Keep the provider held longer than the ordinary client read deadline. The
/// same native controls, reload, follower and origin assertions must still run.
#[tokio::test]
async fn oauth_refresh_client_deadline_starts_after_provider_release() {
    run_oauth_refresh_reaches_origin_once_and_shared_flight_reuses_token(
        Duration::from_secs(2),
        Duration::from_millis(3200),
        true,
    )
    .await;
}

/// Withhold the real provider response after observing the native follower.
/// The fixture must report its three-second response deadline, rather than
/// hang or accept the provider's later production transport timeout.
#[tokio::test]
async fn oauth_refresh_stalled_provider_fails_within_response_deadline() {
    let started = Instant::now();
    let fixture = tokio::spawn(
        run_oauth_refresh_reaches_origin_once_and_shared_flight_reuses_token(
            Duration::from_secs(2),
            Duration::ZERO,
            false,
        ),
    );
    let error = tokio::time::timeout(Duration::from_secs(15), fixture)
        .await
        .expect("stalled refresh fixture hung")
        .expect_err("stalled refresh unexpectedly succeeded");
    let panic = error.into_panic();
    let message = panic
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| panic.downcast_ref::<&str>().copied())
        .expect("fixture panic did not contain a message");
    assert_eq!(
        message,
        "held OAuth requests exceeded the response deadline"
    );
    println!("stalled refresh detected within {:?}", started.elapsed());
}

/// Repeat the complete service/approval/OAuth activity fixture concurrently.
/// Each invocation has independent listeners, policy and vault files; the
/// shared test process makes resource sampling and executor contention visible
/// without adding a product load framework.
#[tokio::test]
async fn repeated_service_oauth_activity_runs_concurrently() {
    let tasks: Vec<_> = (0..3)
        .map(|_| {
            tokio::spawn(
                run_oauth_refresh_reaches_origin_once_and_shared_flight_reuses_token(
                    Duration::from_secs(10),
                    Duration::ZERO,
                    true,
                ),
            )
        })
        .collect();
    let mut completed = 0;
    let mut failed = 0;
    for task in tasks {
        match task.await {
            Ok(()) => completed += 1,
            Err(error) => {
                failed += 1;
                eprintln!("repeated service activity task failed: {error}");
            }
        }
    }
    let summary = json!({
        "workload": "repeated-service-oauth-activity-concurrent",
        "iterations": 3,
        "completed": completed,
        "failed": failed,
        "limits": [
            "Three independent native Linux fixtures ran concurrently.",
            "Each fixture retained the existing one-refresh shared-flight, service approval, authorization, eight health requests and authenticated stats control.",
            "This is a short repeated observation; it does not claim a throughput target, long-duration growth bound, OOM limit, or non-Linux coverage."
        ]
    });
    println!("service-639 repeated activity summary: {summary}");
    if let Some(path) = std::env::var_os("SAFEYOLO_639_ACTIVITY_SUMMARY") {
        std::fs::write(path, serde_json::to_vec_pretty(&summary).unwrap()).unwrap();
    }
    assert_eq!(completed, 3);
    assert_eq!(failed, 0);
}

/// A refreshed credential is checked on the actual native forwarding path. The
/// policy denies `credential:use` for the replacement's credential type;
/// the controlled origin must never receive a request or the replacement.
async fn check_refreshed_credential_deny(replacement: &str, credential_type: &str) {
    let root = tempfile::tempdir().unwrap();
    let root_path = root.path();
    for directory in ["data", "builtin", "services"] {
        std::fs::create_dir_all(root_path.join(directory)).unwrap();
    }
    std::fs::write(root_path.join("admin-token"), b"operator-token").unwrap();
    std::fs::write(root_path.join("data/agent_token"), b"agent-token").unwrap();
    std::fs::write(
        root_path.join("services/simple.yaml"),
        SERVICE.replace(
            "allow_http: true",
            "allow_http: true\n  refresh_on_401: true",
        ),
    )
    .unwrap();

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let origin_seen = Arc::new(Mutex::new(Vec::new()));
    let origin_task = tokio::spawn(origin(origin_listener, origin_seen.clone(), origin_port));
    let token_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let token_port = token_listener.local_addr().unwrap().port();
    let token_seen = Arc::new(Mutex::new(Vec::new()));
    let token_task = tokio::spawn({
        let token_seen = token_seen.clone();
        let body =
            serde_json::to_vec(&json!({"access_token": replacement, "expires_in": 3600})).unwrap();
        async move {
            let Ok((mut stream, _)) = token_listener.accept().await else {
                return;
            };
            let mut request = Vec::new();
            let mut buffer = [0_u8; 4096];
            loop {
                let Ok(size) = stream.read(&mut buffer).await else {
                    return;
                };
                if size == 0 {
                    return;
                }
                request.extend_from_slice(&buffer[..size]);
                if let Some(split) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                    let length = std::str::from_utf8(&request[..split])
                        .ok()
                        .and_then(|headers| {
                            headers.lines().find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                        })
                        .unwrap_or(0);
                    if request.len() >= split + 4 + length {
                        break;
                    }
                }
            }
            token_seen.lock().unwrap().push(request);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.write_all(&body).await;
        }
    });

    std::fs::write(
        root_path.join("policy.toml"),
        refreshed_credential_policy(origin_port, credential_type),
    )
    .unwrap();
    std::fs::write(root_path.join("data/credentials.key"), PASS).unwrap();
    let vault_path = root_path.join("data/credentials.enc");
    let vault = Vault::unlock(&vault_path, &Secret::new(PASS)).unwrap();
    let mut oauth = Credential::new(
        "simple-secret",
        "oauth2",
        Secret::new("synthetic-expired-access"),
    );
    oauth.refresh_token = Some(Secret::new("synthetic-refresh"));
    oauth.token_url = Some(format!("http://127.0.0.1:{token_port}/oauth/token"));
    oauth.client_id = Some("synthetic-client".into());
    oauth.client_secret = Some(Secret::new("synthetic-client-secret"));
    // Approve the current credential first, then expire it at the request
    // boundary. Canonical decisions refuse an already expired option.
    oauth.expires_at = Some("2099-01-01T00:00:00+00:00".into());
    vault.store(oauth.clone()).unwrap();

    let socket = root_path.join("alice.sock");
    let mut runtime_config = config(root_path);
    runtime_config.native_product = true;
    let mut proxy = Proxy::start(runtime_config).await.unwrap();
    let pending = raw_http(&socket, &request_access()).await;
    status(&pending, "202");
    let approval =
        approve_service_with_existing_consumer(root_path, &pending, "simple-secret").await;
    assert!(
        approval.status.success(),
        "approval failed: {}",
        String::from_utf8_lossy(&approval.stderr)
    );
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let watcher = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => { proxy.shutdown().await; break; }
                _ = proxy.wait_for_service_catalog_check() => { let _ = proxy.reload_services_if_changed().await; }
                _ = proxy.wait_for_policy_check() => { let _ = proxy.reload_policy_if_changed().await; }
            }
        }
    });
    let view = wait_for_alice(&socket).await;
    let gateway_token = view["authorized"]["simple"]["token"]
        .as_str()
        .unwrap()
        .to_owned();

    oauth.expires_at = Some("2020-01-01T00:00:00+00:00".into());
    vault.store(oauth).unwrap();
    let denied =
        send_agent_with_unrelated_credential(&socket, origin_port, &gateway_token, "127.0.0.1")
            .await;
    status(&denied, "403");
    assert!(String::from_utf8_lossy(&denied).contains("credential-guard"));
    assert!(origin_seen.lock().unwrap().is_empty());
    assert_eq!(token_seen.lock().unwrap().len(), 1);
    let request_id = response_header(&denied, "x-safeyolo-request-id").unwrap();
    wait_for_audit_count(
        &root_path.join("audit.jsonl"),
        "security.credential_guard.evaluated",
        &request_id,
        2,
    )
    .await;
    let event_rows: Vec<Value> = std::fs::read_to_string(root_path.join("audit.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(event_rows.iter().any(|row| {
        row["event"] == "security.credential_guard.evaluated"
            && row["request_id"] == request_id
            && row["details"]["outcome"] == "blocked"
    }));
    let guard_rows: Vec<_> = event_rows
        .iter()
        .filter(|row| {
            row["event"] == "security.credential_guard.evaluated" && row["request_id"] == request_id
        })
        .collect();
    assert_eq!(
        guard_rows.len(),
        2,
        "initial unrelated header and refreshed replacement each get one guard row"
    );
    assert_eq!(
        guard_rows[0]["details"]["evaluations"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let initial = &guard_rows[0]["details"]["evaluations"][0];
    assert_eq!(initial["finding"]["credential_type"], "unrelated");
    assert_eq!(initial["finding"]["header"], "X-Api-Key");
    assert_eq!(initial["effect"], "allow");
    assert_eq!(
        guard_rows[1]["details"]["evaluations"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(
        !event_rows
            .iter()
            .any(|row| { row["event"] == "gateway.evaluated" && row["request_id"] == request_id })
    );
    wait_for_audit_count(
        &root_path.join("audit.jsonl"),
        "security.credential_guard",
        &request_id,
        2,
    )
    .await;
    let audit = std::fs::read_to_string(root_path.join("audit.jsonl")).unwrap();
    assert_eq!(
        audit
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|row| row["event"] == "security.credential_guard"
                && row["request_id"] == request_id)
            .count(),
        2,
        "unrelated credentials are audited once despite final gateway checking"
    );
    assert_eq!(
        audit
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|row| row["event"] == "security.credential_guard"
                && row["request_id"] == request_id
                && row["details"]["rule"] == "unrelated")
            .count(),
        1,
        "the unrelated budgeted credential is evaluated and charged once"
    );
    for secret in [
        replacement,
        &gateway_token,
        "unrelated-synthetic",
        "synthetic-refresh",
    ] {
        assert!(!audit.contains(secret));
        assert!(!String::from_utf8_lossy(&denied).contains(secret));
    }
    let finding = &guard_rows[1]["details"]["evaluations"][0]["finding"];
    assert_eq!(finding["credential_type"], credential_type);
    let _ = stop_tx.send(());
    watcher.await.unwrap();
    origin_task.abort();
    token_task.abort();
}

#[tokio::test]
async fn gateway_refreshed_github_credential_use_deny_blocks_before_origin() {
    check_refreshed_credential_deny(
        "ghr_synthetic_refreshed_access_token_value_123456",
        "github-refresh",
    )
    .await;
}

#[tokio::test]
async fn gateway_refreshed_unknown_bearer_use_deny_blocks_before_origin() {
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    for replacement in [
        "dev-placeholder".to_owned(),
        format!("{}A", alphabet.repeat(2)),
    ] {
        check_refreshed_credential_deny(&replacement, "unknown").await;
    }
}

/// A selected service without an auth stanza removes the gateway token and
/// still forwards over an HTTPS origin. The final credential guard must skip
/// this intentionally materialized absence without losing the authorized,
/// nonsecret evidence that operators and the owning agent need.
const DISCLOSURE_CHILD_DIRECTORY: &str = "SAFEYOLO_GATEWAY_DISCLOSURE_TEST_DIRECTORY";
const DISCLOSURE_CREDENTIAL_CANARY: &str = "exact-disclosure-origin-credential";
const DISCLOSURE_CONTROL: &str = "ordinary-disclosure-control";

#[test]
fn gateway_no_auth_selection_removes_token_before_https_origin() {
    let Some(directory) = std::env::var_os(DISCLOSURE_CHILD_DIRECTORY) else {
        let root = tempfile::tempdir().unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "gateway_no_auth_selection_removes_token_before_https_origin",
                "--nocapture",
            ])
            .env(DISCLOSURE_CHILD_DIRECTORY, root.path())
            .env("SAFEYOLO_DATA_DIR", root.path().join("data"))
            .output()
            .unwrap();
        for diagnostic in [&output.stdout, &output.stderr] {
            assert!(
                !diagnostic.windows(4).any(|window| window == b"sgw_"),
                "gateway token reached child diagnostics"
            );
            assert!(
                !diagnostic
                    .windows(DISCLOSURE_CREDENTIAL_CANARY.len())
                    .any(|window| window == DISCLOSURE_CREDENTIAL_CANARY.as_bytes()),
                "credential canary reached child diagnostics"
            );
        }
        assert!(output.status.success(), "gateway disclosure child failed");
        assert!(root.path().join("completed").exists());
        return;
    };

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(gateway_no_auth_disclosure_workflow(Path::new(&directory)));
    std::fs::write(Path::new(&directory).join("completed"), b"complete").unwrap();
}

async fn gateway_no_auth_disclosure_workflow(root_path: &Path) {
    for directory in ["data", "builtin", "services"] {
        std::fs::create_dir_all(root_path.join(directory)).unwrap();
    }
    std::fs::write(root_path.join("admin-token"), b"operator-token").unwrap();
    std::fs::write(root_path.join("data/agent_token"), b"agent-token").unwrap();
    std::fs::write(root_path.join("services/simple.yaml"), NO_AUTH_SERVICE).unwrap();

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let origin_seen = Arc::new(Mutex::new(Vec::new()));
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let origin_ca = root_path.join("origin-ca.pem");
    std::fs::write(&origin_ca, cert.pem()).unwrap();
    let origin_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
    )
    .unwrap();
    let origin_task = tokio::spawn({
        let origin_seen = origin_seen.clone();
        async move {
            let Ok((socket, _)) = origin_listener.accept().await else {
                return;
            };
            let Ok(stream) = TlsAcceptor::from(Arc::new(origin_tls)).accept(socket).await else {
                return;
            };
            serve_origin_response(stream, origin_seen).await;
        }
    });

    let mut runtime_config = config(root_path);
    runtime_config.upstream_ca_file = Some(origin_ca);
    runtime_config.flow_store_enabled = true;
    interception_ca(root_path, &mut runtime_config);
    let mut policy = bound_gateway_policy(origin_port).replace("127.0.0.1", "localhost");
    policy.push_str(
        r#"

[addons.test_context]
target_hosts = ["localhost"]
"#,
    );
    std::fs::write(root_path.join("policy.toml"), policy).unwrap();
    std::fs::write(root_path.join("data/credentials.key"), PASS).unwrap();
    let vault_path = root_path.join("data/credentials.enc");
    let vault = Vault::unlock(&vault_path, &Secret::new(PASS)).unwrap();
    vault
        .store(Credential::new(
            "simple-secret",
            "bearer",
            Secret::new(DISCLOSURE_CREDENTIAL_CANARY),
        ))
        .unwrap();

    let socket = root_path.join("alice.sock");
    let proxy = Proxy::start(runtime_config).await.unwrap();
    let view = wait_for_alice(&socket).await;
    let gateway_token = view["authorized"]["simple"]["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let response = send_agent_with_scheme_and_headers(
        &socket,
        origin_port,
        &gateway_token,
        "localhost",
        "https",
        &format!(
            "X-SafeYolo-Test-Context: run=disclosure;agent=alice;test=no-auth\r\nX-Disclosure-Control: {DISCLOSURE_CONTROL}\r\n"
        ),
        Duration::from_secs(3),
    )
    .await;
    status(&response, "200");
    let request_id = response_header(&response, "x-safeyolo-request-id").unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while origin_seen.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let request = origin_seen.lock().unwrap()[0].clone();
    assert!(
        !request
            .windows(b"Authorization:".len())
            .any(|window| window.eq_ignore_ascii_case(b"Authorization:"))
    );
    assert!(
        !request
            .windows(DISCLOSURE_CREDENTIAL_CANARY.len())
            .any(|window| window == DISCLOSURE_CREDENTIAL_CANARY.as_bytes())
    );
    assert!(
        request
            .windows(DISCLOSURE_CONTROL.len())
            .any(|window| window == DISCLOSURE_CONTROL.as_bytes())
    );

    let detail = wait_for_owned_flow(&socket).await;
    assert_eq!(detail["evidence_owner"], "alice");
    let headers = detail["request_headers_json"].as_str().unwrap();
    assert!(headers.contains(DISCLOSURE_CONTROL));
    assert!(!headers.contains(&gateway_token));
    assert!(!headers.contains(DISCLOSURE_CREDENTIAL_CANARY));
    assert!(headers.contains("[\"Authorization\", \"[GATEWAY:..."));

    proxy.shutdown().await;
    origin_task.abort();

    let canaries = [gateway_token.as_str(), DISCLOSURE_CREDENTIAL_CANARY];
    let event_rows = assert_jsonl_rows_exclude_canaries(&root_path.join("audit.jsonl"), &canaries);
    let gateway_event = event_rows
        .iter()
        .find(|row| row["event"] == "gateway.evaluated" && row["request_id"] == request_id)
        .unwrap();
    assert_eq!(
        gateway_event["details"]["metadata"]["gateway_injected_header"],
        serde_json::Value::Null
    );
    assert_eq!(gateway_event["details"]["stats"]["injected"], 0);

    let audit_rows = assert_jsonl_rows_exclude_canaries(&root_path.join("audit.jsonl"), &canaries);
    let gateway_audit = audit_rows
        .iter()
        .find(|row| row["event"] == "gateway.allow" && row["request_id"] == request_id)
        .unwrap();
    assert_eq!(gateway_audit["agent"], "alice");
    assert_eq!(gateway_audit["details"]["service"], "simple");
    assert_eq!(gateway_audit["details"]["capability"], "reader");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn locked_vault_does_not_delay_readiness_independent_traffic_or_leak_controls() {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    for name in ["data", "builtin", "services"] {
        std::fs::create_dir_all(root.join(name)).unwrap();
    }
    std::fs::write(root.join("admin-token"), b"operator-token").unwrap();
    std::fs::write(root.join("data/agent_token"), b"agent-token").unwrap();
    std::fs::write(root.join("data/credentials.key"), PASS).unwrap();
    let vault = Vault::unlock(root.join("data/credentials.enc"), &Secret::new(PASS)).unwrap();
    vault
        .store(Credential::new(
            "simple-secret",
            "bearer",
            Secret::new("synthetic-stored-value"),
        ))
        .unwrap();
    std::fs::write(root.join("builtin/simple.yaml"), SERVICE).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let origin_task = tokio::spawn(origin(listener, seen.clone(), port));
    let policy = bound_gateway_policy(port)
        .replace(
            "detection_level = \"none\"",
            "detection_level = \"standard\"",
        )
        .replace(
            "use_default_credential_rules = false",
            "use_default_credential_rules = true",
        )
        .replace(
            "standard_auth_headers = []",
            "standard_auth_headers = [\"x-api-key\"]",
        )
        + "\n[credential.held-leak]\nmatch = ['locked-leak-[a-z]+']\nheaders = ['x-api-key']\nallowed_hosts = ['elsewhere.invalid']\n";
    std::fs::write(root.join("policy.toml"), policy).unwrap();
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(root.join("data/credentials.lock"))
        .unwrap();
    let provider = root.join("op");
    let provider_call = root.join("provider-called");
    std::fs::write(
        &provider,
        format!(
            "#!/bin/sh\n[ \"$1\" = read ] && [ \"$2\" = --no-newline ] && [ \"$3\" = op://synthetic/item/field ] || exit 2\n: > '{}'\nprintf synthetic-provider-value\n",
            provider_call.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&provider, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut configuration = config(root);
    configuration.native_config_dir = Some(root.to_owned());
    configuration.native_settings = Some(safeyolo_proxy::native_config::Settings {
        onepassword_executable: Some(provider.clone()),
        ..Default::default()
    });
    assert_eq!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let proxy = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::spawn(Proxy::start(configuration)),
    )
    .await
    .expect("vault lock blocked proxy readiness")
    .unwrap()
    .unwrap();
    assert!(root.join("ready.json").is_file());
    let socket = root.join("alice.sock");
    let view = wait_for_alice(&socket).await;
    let token = view["authorized"]["simple"]["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut selected = tokio::spawn({
        let socket = socket.clone();
        let token = token.clone();
        async move { send_agent(&socket, port, &token, "127.0.0.1").await }
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut selected)
            .await
            .is_err(),
        "credential-consuming request did not await the held vault"
    );
    let plain = raw_http(&socket, format!("GET http://127.0.0.1:{port}/independent HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes()).await;
    status(&plain, "200");
    let leak = raw_http(&socket, format!("GET http://127.0.0.1:{port}/independent HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Api-Key: locked-leak-secret\r\nConnection: close\r\n\r\n").as_bytes()).await;
    status(&leak, "428");
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert!(!provider_call.exists());
    drop(lock);
    let injected = selected.await.unwrap();
    status(&injected, "200");
    assert!(seen.lock().unwrap().iter().any(|request| {
        request
            .windows(b"Bearer synthetic-stored-value".len())
            .any(|bytes| bytes == b"Bearer synthetic-stored-value")
    }));
    let mut reference = Credential::new("simple-secret", "bearer", Secret::new(""));
    reference.reference = Some(safeyolo_proxy::credentials::ExternalReference::Onepassword(
        "op://synthetic/item/field".into(),
    ));
    vault.store(reference).unwrap();
    status(&send_agent(&socket, port, &token, "127.0.0.1").await, "200");
    assert!(provider_call.exists());
    assert!(
        seen.lock()
            .unwrap()
            .last()
            .unwrap()
            .windows(b"Bearer synthetic-provider-value".len())
            .any(|bytes| bytes == b"Bearer synthetic-provider-value")
    );
    assert!(
        !std::fs::read(root.join("data/credentials.enc"))
            .unwrap()
            .windows(b"synthetic-provider-value".len())
            .any(|bytes| bytes == b"synthetic-provider-value")
    );
    std::fs::write(&provider, "#!/bin/sh\nexit 1\n").unwrap();
    let before = seen.lock().unwrap().len();
    status(&send_agent(&socket, port, &token, "127.0.0.1").await, "503");
    assert_eq!(seen.lock().unwrap().len(), before);
    proxy.shutdown().await;
    origin_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passphrase_storage_requires_operator_unlock_after_lock_and_restart() {
    use safeyolo_proxy::credentials::create_passphrase;
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    for name in ["data", "builtin", "services"] {
        std::fs::create_dir_all(root.join(name)).unwrap();
    }
    std::fs::write(root.join("admin-token"), b"operator-token").unwrap();
    std::fs::write(root.join("data/agent_token"), b"agent-token").unwrap();
    std::fs::write(root.join("config.toml"), "data_dir = \"data\"\nadmin_port = 0\nadmin_api_token_file = \"admin-token\"\nreadiness_file = \"ready.json\"\n").unwrap();
    let pass_file = root.join("operator-passphrase");
    std::fs::write(&pass_file, PASS).unwrap();
    std::fs::set_permissions(&pass_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let input = root.join("credential-input");
    std::fs::write(&input, "synthetic-protected-value").unwrap();
    let cli = |arguments: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_safeyolo"))
            .arg("--config")
            .arg(root.join("config.toml"))
            .args(arguments)
            .output()
            .unwrap();
        for bytes in [&output.stdout, &output.stderr] {
            assert!(!String::from_utf8_lossy(bytes).contains(PASS));
            assert!(!String::from_utf8_lossy(bytes).contains("synthetic-protected-value"));
        }
        output
    };
    let vault = create_passphrase(&root.join("data"), &Secret::new(PASS)).unwrap();
    vault
        .store(Credential::new(
            "simple-secret",
            "bearer",
            Secret::new("synthetic-protected-value"),
        ))
        .unwrap();
    std::fs::write(root.join("builtin/simple.yaml"), SERVICE).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let origin_task = tokio::spawn(origin(listener, seen.clone(), port));
    let policy = bound_gateway_policy(port)
        .replace(
            "detection_level = \"none\"",
            "detection_level = \"standard\"",
        )
        .replace(
            "use_default_credential_rules = false",
            "use_default_credential_rules = true",
        )
        .replace(
            "standard_auth_headers = []",
            "standard_auth_headers = [\"x-api-key\"]",
        )
        + "\n[credential.locked-leak]\nmatch = ['locked-leak-[a-z]+']\nheaders = ['x-api-key']\nallowed_hosts = ['elsewhere.invalid']\n";
    std::fs::write(root.join("policy.toml"), policy).unwrap();
    for _ in 0..2 {
        let encrypted = std::fs::read(root.join("data/credentials.enc")).unwrap();
        let proxy = Proxy::start(config(root)).await.unwrap();
        let ready: Value =
            serde_json::from_slice(&std::fs::read(root.join("ready.json")).unwrap()).unwrap();
        let admin_port = ready["admin_port"].as_u64().unwrap() as u16;
        let socket = root.join("alice.sock");
        let view = wait_for_alice(&socket).await;
        let token = view["authorized"]["simple"]["token"].as_str().unwrap();
        let before = seen.lock().unwrap().len();
        status(&send_agent(&socket, port, token, "127.0.0.1").await, "503");
        assert_eq!(seen.lock().unwrap().len(), before);
        let plain = raw_http(&socket, format!("GET http://127.0.0.1:{port}/independent HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes()).await;
        status(&plain, "200");
        let leak = raw_http(&socket, format!("GET http://127.0.0.1:{port}/independent HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Api-Key: locked-leak-secret\r\nConnection: close\r\n\r\n").as_bytes()).await;
        status(&leak, "428");
        for (authorization, document, expected) in [
            ("agent-token", json!({"passphrase":PASS}).to_string(), "401"),
            ("operator-token", format!("{{bad-{PASS}"), "400"),
            (
                "operator-token",
                json!({"passphrase":"wrong"}).to_string(),
                "400",
            ),
        ] {
            let reply = admin_http(admin_port, format!("POST /admin/credentials/unlock HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {authorization}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{document}", document.len()).as_bytes()).await;
            status(&reply, expected);
            assert!(!String::from_utf8_lossy(&reply).contains(PASS));
        }
        let missing = cli(&["credentials", "unlock"]);
        assert!(!missing.status.success());
        assert!(String::from_utf8_lossy(&missing.stderr).contains("--passphrase-file"));
        assert!(
            cli(&[
                "credentials",
                "unlock",
                "--passphrase-file",
                pass_file.to_str().unwrap()
            ])
            .status
            .success()
        );
        status(&send_agent(&socket, port, token, "127.0.0.1").await, "200");
        assert!(
            seen.lock()
                .unwrap()
                .last()
                .unwrap()
                .windows(b"Bearer synthetic-protected-value".len())
                .any(|bytes| bytes == b"Bearer synthetic-protected-value")
        );
        assert!(cli(&["credentials", "lock"]).status.success());
        let before = seen.lock().unwrap().len();
        status(&send_agent(&socket, port, token, "127.0.0.1").await, "503");
        assert_eq!(seen.lock().unwrap().len(), before);
        assert_eq!(
            std::fs::read(root.join("data/credentials.enc")).unwrap(),
            encrypted
        );
        assert_eq!(
            std::fs::read_to_string(root.join("data/credentials.key")).unwrap(),
            safeyolo_proxy::credentials::PASSPHRASE_KEY_MARKER
        );
        // A write with an explicitly supplied passphrase also unlocks the
        // current process. Its encrypted publication remains a real CLI write.
        let written = cli(&[
            "credentials",
            "add",
            "simple-secret",
            "--value-file",
            input.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
        ]);
        assert!(
            written.status.success(),
            "{}",
            String::from_utf8_lossy(&written.stderr)
        );
        status(&send_agent(&socket, port, token, "127.0.0.1").await, "200");
        proxy.shutdown().await;
    }
    origin_task.abort();
}
