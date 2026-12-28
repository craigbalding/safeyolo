//! Owned UDS/origin traffic checks. No TestContext claim or configured targets
//! participate, so these exercise the ordinary RequestLogger hook lifetime.
use crate::{Config, Proxy, Runtime};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, body::Incoming, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{Value, json};
use std::{convert::Infallible, io::Write, path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixStream},
    time::timeout,
};

const LIMIT: Duration = Duration::from_secs(5);
const STREAMED_SIZE: usize = 10 * 1024 * 1024 + 1;

fn config(directory: &Path, quiet: bool) -> Config {
    let policy = directory.join("policy.json");
    std::fs::write(
        &policy,
        json!({
            "permissions":[{"action":"network:request","resource":"*","effect":"allow"}],
            "addons":{"request_logger":{"quiet_hosts":{"hosts":if quiet {vec!["logical.invalid"]} else {vec![]}}}}
        }).to_string(),
    ).unwrap();
    serde_json::from_value(json!({
        "listeners":[{"agent_id":"alice","socket_path":directory.join("alice.sock")},
                     {"agent_id":"bob","socket_path":directory.join("bob.sock")}],
        "policy_file":policy,"data_dir":directory.join("data"),"readiness_file":directory.join("ready"),
        "audit_log_path":directory.join("audit.jsonl"),
        "audit_log_request_start":true,
        "flow_store_enabled":false,"flow_store_db_path":directory.join("flows.sqlite3"),
        "circuit_breaker_enabled":false,"circuit_state_file":""
    }))
    .unwrap()
}
fn stats(runtime: &Runtime) -> Value {
    runtime
        .request_logger()
        .stats()
        .unwrap()
        .document()
        .json()
        .unwrap()
}
fn expected_stats(requests: u64, quieted: u64, responses: u64) -> Value {
    json!({"requests_total":requests,"requests_quieted":quieted,"responses_total":responses,"blocks_total":0})
}
fn records(directory: &Path) -> Vec<Value> {
    std::fs::read_to_string(directory.join("audit.jsonl"))
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        // Keep the legacy hook projection separate from connection history.
        .filter(|row: &Value| {
            !(row["event"] == "security.indicator"
                && row["details"]["sensor"] == "connection-history.v1")
        })
        .filter(|row: &Value| {
            !matches!(
                row["event"].as_str(),
                Some(
                    "network.connection"
                        | "traffic.flow"
                        | "traffic.request_outcome"
                        | "traffic.egress"
                        | "traffic.tunnel"
                        | "traffic.websocket.start"
                        | "traffic.websocket.message"
                        | "traffic.websocket.end"
                        | "security.network_guard.evaluated"
                        | "security.credential_guard.evaluated"
                        | "agent.api_response"
                        | "gateway.evaluated"
                )
            )
        })
        .collect()
}
fn cleanup(directory: &Path) {
    for name in ["alice.sock", "bob.sock", "ready"] {
        assert!(!directory.join(name).exists(), "left behind {name}");
    }
}
fn owned_egress(directory: &Path, host: &str, port: u16, expected: usize) {
    let events: Vec<Value> = std::fs::read_to_string(directory.join("audit.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let egress: Vec<_> = events
        .iter()
        .filter(|row| row["event"] == "traffic.egress")
        .collect();
    assert_eq!(egress.len(), expected);
    assert!(
        egress
            .iter()
            .all(|row| row["host"] == host && row["details"]["port"] == port)
    );
    assert!(
        !events
            .iter()
            .any(|row| row["event"] == "ops.test_context.request_applied")
    );
}
fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}
async fn listener() -> (TcpListener, std::net::SocketAddr) {
    crate::test_owned_endpoint::bind().await
}
async fn read_head(stream: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
    let mut head = Vec::new();
    timeout(LIMIT, async {
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
    })
    .await
    .unwrap();
    head
}
async fn origin_request(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
    let head = read_head(stream).await;
    let length = std::str::from_utf8(&head)
        .unwrap()
        .lines()
        .find_map(|line| {
            line.split_once(':')
                .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .map(|(_, value)| value.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    let mut body = vec![0; length];
    timeout(LIMIT, stream.read_exact(&mut body))
        .await
        .unwrap()
        .unwrap();
    body
}
async fn start_request(
    socket: &Path,
    origin: std::net::SocketAddr,
    route: &str,
    length: usize,
    encoding: &str,
) -> UnixStream {
    let mut stream = UnixStream::connect(socket).await.unwrap();
    stream.write_all(format!(
        "POST http://{origin}{route} HTTP/1.1\r\nHost: logical.invalid:{}\r\nConnection: close\r\nContent-Encoding: {encoding}\r\nContent-Length: {length}\r\n\r\n",
        origin.port()
    ).as_bytes()).await.unwrap();
    stream
}
async fn send(
    socket: &Path,
    origin: std::net::SocketAddr,
    route: &str,
    body: &[u8],
    encoding: &str,
) -> Vec<u8> {
    let mut stream = start_request(socket, origin, route, body.len(), encoding).await;
    stream.write_all(body).await.unwrap();
    let mut reply = Vec::new();
    timeout(LIMIT, stream.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    reply
}
fn attribution(agent: &str) -> Value {
    json!({"evidence_owner":agent,"trusted_transport_identity":agent,"initiator":"unknown",
        "attribution_status":"resolved","attribution_provenance":{"transport_source":"uds","uds_agent":agent}})
}
// Compare complete source-shaped values and insertion order. Only live clock,
// elapsed duration and generated request/connection/runtime IDs are observed.
fn check_event(
    row: &Value,
    agent: &str,
    host: &str,
    path: &str,
    response: bool,
    size: usize,
    started: bool,
) {
    let timestamp = row["ts"].as_str().unwrap();
    time::OffsetDateTime::parse(timestamp, &time::format_description::well_known::Rfc3339).unwrap();
    let mut expected = json!({"schema_version":2,"ts":timestamp,
        "event":if response {"traffic.response"} else {"traffic.request"},
        "kind":"traffic","severity":"low",
        "summary":format!("{} {host}{path}",if response {"200"} else {"POST"})});
    if started {
        let id = row["request_id"].as_str().unwrap();
        assert!(id.starts_with("req-") && id.len() == 36);
        expected["request_id"] = json!(id);
    } else {
        assert!(row.get("request_id").is_none());
    }
    expected["agent"] = json!(agent);
    expected["addon"] = json!("request-logger");
    expected["host"] = json!(host);
    expected["details"] = if response {
        let ms = if started {
            assert!(row["details"]["ms"].as_f64().unwrap().is_finite());
            row["details"]["ms"].clone()
        } else {
            Value::Null
        };
        json!({"path":path,"status":200,"size":size,"ms":ms,"attribution":attribution(agent)})
    } else {
        if row["details"]["phase"] == "start" {
            json!({"phase":"start","method":"POST","path":path,"size":null,"client":null,"attribution":attribution(agent)})
        } else {
            json!({"method":"POST","path":path,"size":size,"client":null,"attribution":attribution(agent)})
        }
    };
    let details = &row["details"];
    assert_eq!(details["instance_id"], details["runtime_id"]);
    assert!(!details["runtime_id"].as_str().unwrap().is_empty());
    assert!(
        details["client_connection_id"]
            .as_str()
            .unwrap()
            .starts_with("conn-")
    );
    assert!(
        details.get("sandbox_run").is_none(),
        "standalone traffic acquired managed-run authority"
    );
    for field in ["instance_id", "runtime_id", "client_connection_id"] {
        expected["details"][field] = details[field].clone();
    }
    assert_eq!(row, &expected);
    assert_eq!(
        serde_json::to_string(row).unwrap(),
        serde_json::to_string(&expected).unwrap()
    );
}

#[tokio::test]
async fn ordinary_h1_without_test_context_logs_plain_and_decoded_gzip() {
    let directory = tempfile::tempdir().unwrap();
    let proxy = Proxy::start(config(directory.path(), false)).await.unwrap();
    let runtime = proxy.runtime.read().unwrap().clone();
    assert!(runtime.policy.is_some());
    let (origin, address) = listener().await;
    let host = address.ip().to_string();
    let port = address.port();
    let peer = tokio::spawn(async move {
        for compressed in [false, true] {
            let (mut stream, _) = timeout(LIMIT, origin.accept()).await.unwrap().unwrap();
            let body = origin_request(&mut stream).await;
            assert_eq!(
                body,
                if compressed {
                    gzip(b"request body")
                } else {
                    b"request body".to_vec()
                }
            );
            let body = if compressed {
                gzip(b"response body")
            } else {
                b"response body".to_vec()
            };
            stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Encoding: {}\r\nConnection: close\r\n\r\n",body.len(),if compressed {"gzip"} else {"identity"}).as_bytes()).await.unwrap();
            stream.write_all(&body).await.unwrap();
            stream.shutdown().await.unwrap();
        }
    });
    for (agent, compressed) in [("alice", false), ("bob", true)] {
        let body = if compressed {
            gzip(b"request body")
        } else {
            b"request body".to_vec()
        };
        let reply = send(
            &directory.path().join(format!("{agent}.sock")),
            address,
            "/plain;parameter?query=private",
            &body,
            if compressed { "gzip" } else { "identity" },
        )
        .await;
        assert!(reply.starts_with(b"HTTP/1.1 200"));
    }
    timeout(LIMIT, peer).await.unwrap().unwrap();
    proxy.shutdown().await;
    cleanup(directory.path());
    assert_eq!(stats(&runtime), expected_stats(2, 0, 2));
    assert_eq!(
        super::metrics_stats(&runtime),
        json!({"requests_total":2,"requests_success":2,"requests_blocked":0,"blocks_by_source":{},"domains_tracked":1})
    );
    let rows: Vec<_> = records(directory.path())
        .into_iter()
        .filter(|row| {
            matches!(
                row["event"].as_str(),
                Some("traffic.request" | "traffic.response")
            )
        })
        .collect();
    assert_eq!(rows.len(), 4);
    for (i, agent) in ["alice", "bob"].iter().enumerate() {
        check_event(
            &rows[i * 2],
            agent,
            "logical.invalid",
            "/plain",
            false,
            12,
            true,
        );
        check_event(
            &rows[i * 2 + 1],
            agent,
            "logical.invalid",
            "/plain",
            true,
            13,
            true,
        );
        assert_eq!(rows[i * 2]["request_id"], rows[i * 2 + 1]["request_id"]);
    }
    owned_egress(directory.path(), &host, port, 2);
}

#[tokio::test]
async fn quiet_invalid_coding_is_never_decoded_on_either_leg() {
    let directory = tempfile::tempdir().unwrap();
    let proxy = Proxy::start(config(directory.path(), true)).await.unwrap();
    let runtime = proxy.runtime.read().unwrap().clone();
    let (origin, address) = listener().await;
    let host = address.ip().to_string();
    let port = address.port();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        assert_eq!(origin_request(&mut stream).await, b"invalid gzip");
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\ninvalid gzip").await.unwrap();
    });
    let reply = send(
        &directory.path().join("alice.sock"),
        address,
        "/quiet",
        b"invalid gzip",
        "gzip",
    )
    .await;
    assert!(reply.starts_with(b"HTTP/1.1 200") && reply.ends_with(b"invalid gzip"));
    timeout(LIMIT, peer).await.unwrap().unwrap();
    proxy.shutdown().await;
    cleanup(directory.path());
    assert_eq!(stats(&runtime), expected_stats(1, 1, 0));
    assert_eq!(
        super::metrics_stats(&runtime),
        json!({"requests_total":1,"requests_success":1,"requests_blocked":0,"blocks_by_source":{},"domains_tracked":1})
    );
    assert!(
        records(directory.path())
            .iter()
            .all(|row| { !matches!(row["event"].as_str(), Some("traffic.response")) })
    );
    let starts: Vec<_> = records(directory.path())
        .into_iter()
        .filter(|row| row["event"] == "traffic.request")
        .collect();
    assert_eq!(
        starts.len(),
        1,
        "explicit durability retains request starts for quiet hosts"
    );
    assert_eq!(starts[0]["details"]["phase"], "start");
    assert!(starts[0]["details"]["size"].is_null());
    owned_egress(directory.path(), &host, port, 1);
}

#[tokio::test]
async fn metrics_count_reached_hooks_and_classify_upstream_statuses() {
    let directory = tempfile::tempdir().unwrap();
    let proxy = Proxy::start(config(directory.path(), false)).await.unwrap();
    let runtime = proxy.runtime.read().unwrap().clone();
    let (origin, address) = listener().await;
    let host = address.ip().to_string();
    let port = address.port();
    let cases = [
        (200, "identity", "identity"),
        (302, "identity", "identity"),
        (429, "identity", "identity"),
        (500, "identity", "identity"),
        (504, "identity", "identity"),
        (200, "gzip", "identity"),
        (200, "identity", "gzip"),
    ];
    let peer = tokio::spawn(async move {
        for (status, _, encoding) in cases {
            let (mut stream, _) = timeout(LIMIT, origin.accept()).await.unwrap().unwrap();
            assert_eq!(origin_request(&mut stream).await, b"req");
            stream.write_all(format!(
                "HTTP/1.1 {status} Owned\r\nContent-Length: 2\r\nContent-Encoding: {encoding}\r\nConnection: close\r\n\r\nok"
            ).as_bytes()).await.unwrap();
        }
    });
    for (status, encoding, _) in cases {
        let reply = send(
            &directory.path().join("alice.sock"),
            address,
            "/metrics-control",
            b"req",
            encoding,
        )
        .await;
        assert!(reply.starts_with(format!("HTTP/1.1 {status}").as_bytes()));
        assert!(reply.ends_with(b"ok"));
    }
    timeout(LIMIT, peer).await.unwrap().unwrap();
    proxy.shutdown().await;
    cleanup(directory.path());
    // Both logger counters advance before their body decode can fail. Metrics
    // runs only after a successful return from that particular logging hook.
    assert_eq!(stats(&runtime), expected_stats(7, 0, 7));
    assert_eq!(
        super::metrics_stats(&runtime),
        json!({
            "requests_total":6,"requests_success":3,"requests_blocked":0,
            "blocks_by_source":{},"domains_tracked":1
        })
    );
    let report = runtime
        .metrics
        .get_json(crate::circuit_runtime::now)
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(report["summary"]["requests_error"], 1);
    assert_eq!(report["summary"]["success_rate"], 0.5);
    assert_eq!(report["domains"].as_object().unwrap().len(), 1);
    let domain = &report["domains"][host.as_str()];
    assert_eq!(domain["requests"], 6);
    assert_eq!(domain["successes"], 3);
    assert_eq!(
        domain["upstream_errors"],
        json!({"429s":1,"5xx":2,"timeouts":1})
    );
    let rows: Vec<_> = records(directory.path())
        .into_iter()
        .filter(|row| {
            matches!(
                row["event"].as_str(),
                Some("traffic.request" | "traffic.response")
            )
        })
        .collect();
    let starts: Vec<_> = rows
        .iter()
        .filter(|row| row["event"] == "traffic.request")
        .collect();
    // Pre-egress durability records every start before completed-body decoding.
    assert_eq!(starts.len(), 7);
    for start in starts {
        assert_eq!(start["details"]["phase"], "start");
        assert!(start["details"]["size"].is_null());
    }
    assert_eq!(
        rows.iter()
            .filter(|row| row["event"] == "traffic.response")
            .count(),
        6
    );
    owned_egress(directory.path(), &host, port, 7);
}

#[tokio::test]
async fn streamed_upload_and_sse_response_use_absent_content_size_zero() {
    let directory = tempfile::tempdir().unwrap();
    let proxy = Proxy::start(config(directory.path(), false)).await.unwrap();
    let runtime = proxy.runtime.read().unwrap().clone();
    let (origin, address) = listener().await;
    let host = address.ip().to_string();
    let port = address.port();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        let body = origin_request(&mut stream).await;
        assert_eq!(body.len(), STREAMED_SIZE);
        assert!(body.iter().all(|byte| *byte == b'x'));
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Encoding: gzip\r\nContent-Length: 12\r\nConnection: close\r\n\r\ninvalid gzip").await.unwrap();
    });
    let body = vec![b'x'; STREAMED_SIZE];
    let reply = send(
        &directory.path().join("alice.sock"),
        address,
        "/streamed",
        &body,
        "gzip",
    )
    .await;
    assert!(reply.starts_with(b"HTTP/1.1 200") && reply.ends_with(b"invalid gzip"));
    timeout(LIMIT, peer).await.unwrap().unwrap();
    proxy.shutdown().await;
    cleanup(directory.path());
    assert_eq!(stats(&runtime), expected_stats(1, 0, 1));
    assert_eq!(
        super::metrics_stats(&runtime),
        json!({"requests_total":1,"requests_success":1,"requests_blocked":0,"blocks_by_source":{},"domains_tracked":1})
    );
    let rows: Vec<_> = records(directory.path())
        .into_iter()
        .filter(|row| {
            matches!(
                row["event"].as_str(),
                Some("traffic.request" | "traffic.response")
            )
        })
        .collect();
    assert_eq!(rows.len(), 2);
    check_event(
        &rows[0],
        "alice",
        "logical.invalid",
        "/streamed",
        false,
        0,
        true,
    );
    check_event(
        &rows[1],
        "alice",
        "logical.invalid",
        "/streamed",
        true,
        0,
        true,
    );
    owned_egress(directory.path(), &host, port, 1);
}

#[tokio::test]
async fn early_response_retains_durable_start_without_completed_request_hooks() {
    let directory = tempfile::tempdir().unwrap();
    let proxy = Proxy::start(config(directory.path(), false)).await.unwrap();
    let runtime = proxy.runtime.read().unwrap().clone();
    let (origin, address) = listener().await;
    let host = address.ip().to_string();
    let port = address.port();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        let _ = read_head(&mut stream).await;
        let mut first = [0; 5];
        stream.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"first");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nearly")
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
    });
    let mut client = start_request(
        &directory.path().join("alice.sock"),
        address,
        "/early",
        STREAMED_SIZE,
        "identity",
    )
    .await;
    client.write_all(b"first").await.unwrap();
    let head = read_head(&mut client).await;
    assert!(head.starts_with(b"HTTP/1.1 200"));
    let mut body = [0; 5];
    timeout(LIMIT, client.read_exact(&mut body))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&body, b"early");
    drop(client);
    timeout(LIMIT, peer).await.unwrap().unwrap();
    proxy.shutdown().await;
    cleanup(directory.path());
    assert_eq!(stats(&runtime), expected_stats(0, 0, 1));
    assert_eq!(
        super::metrics_stats(&runtime),
        json!({"requests_total":0,"requests_success":1,"requests_blocked":0,"blocks_by_source":{},"domains_tracked":1})
    );
    let rows = records(directory.path());
    let starts: Vec<_> = rows
        .iter()
        .filter(|row| row["event"] == "traffic.request" && row["details"]["phase"] == "start")
        .collect();
    assert_eq!(starts.len(), 1);
    assert!(starts[0]["request_id"].as_str().is_some());
    assert!(starts[0]["details"]["size"].is_null());
    let rows: Vec<_> = rows
        .into_iter()
        .filter(|row| {
            matches!(
                row["event"].as_str(),
                Some("traffic.request" | "traffic.response")
            ) && row["details"]["phase"] != "start"
        })
        .collect();
    assert_eq!(rows.len(), 1);
    check_event(
        &rows[0],
        "alice",
        "logical.invalid",
        "/early",
        true,
        5,
        false,
    );
    owned_egress(directory.path(), &host, port, 1);
}

#[tokio::test]
async fn canceled_response_and_real_dial_error_never_fabricate_response_events() {
    let directory = tempfile::tempdir().unwrap();
    let proxy = Proxy::start(config(directory.path(), false)).await.unwrap();
    let runtime = proxy.runtime.read().unwrap().clone();
    let (origin, address) = listener().await;
    let host = address.ip().to_string();
    let port = address.port();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        assert_eq!(origin_request(&mut stream).await, b"request body");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nfirst")
            .await
            .unwrap();
        let mut rest = Vec::new();
        timeout(LIMIT, stream.read_to_end(&mut rest))
            .await
            .unwrap()
            .unwrap();
        assert!(rest.is_empty());
    });
    let mut client = start_request(
        &directory.path().join("alice.sock"),
        address,
        "/cancel",
        12,
        "identity",
    )
    .await;
    client.write_all(b"request body").await.unwrap();
    assert!(read_head(&mut client).await.starts_with(b"HTTP/1.1 200"));
    let mut first = [0; 5];
    client.read_exact(&mut first).await.unwrap();
    assert_eq!(&first, b"first");
    drop(client);
    timeout(LIMIT, peer).await.unwrap().unwrap();
    let reply = send(
        &directory.path().join("bob.sock"),
        address,
        "/refused",
        b"request body",
        "identity",
    )
    .await;
    assert!(reply.starts_with(b"HTTP/1.1 502"));
    proxy.shutdown().await;
    cleanup(directory.path());
    assert_eq!(stats(&runtime), expected_stats(2, 0, 0));
    assert_eq!(
        super::metrics_stats(&runtime),
        json!({"requests_total":2,"requests_success":0,"requests_blocked":0,"blocks_by_source":{},"domains_tracked":1})
    );
    let rows: Vec<_> = records(directory.path())
        .into_iter()
        .filter(|row| {
            matches!(
                row["event"].as_str(),
                Some("traffic.request" | "traffic.response")
            )
        })
        .collect();
    assert_eq!(rows.len(), 2);
    check_event(
        &rows[0],
        "alice",
        "logical.invalid",
        "/cancel",
        false,
        12,
        true,
    );
    check_event(
        &rows[1],
        "bob",
        "logical.invalid",
        "/refused",
        false,
        12,
        true,
    );
    // The development egress event includes the refused owned dial attempt.
    owned_egress(directory.path(), &host, port, 2);
}

fn owned_h2_tls(
    directory: &Path,
    host: &str,
    configuration: &mut Config,
) -> (
    rustls::ServerConfig,
    tokio_rustls::TlsConnector,
    String,
    String,
) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let ca = params.self_signed(&key).unwrap();
    let ca_path = directory.join("interception-ca.pem");
    std::fs::write(&ca_path, format!("{}{}", key.serialize_pem(), ca.pem())).unwrap();
    configuration.tls_ca_file = Some(ca_path);
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
    let upstream_path = directory.join("upstream-ca.pem");
    std::fs::write(&upstream_path, cert.pem()).unwrap();
    configuration.upstream_ca_file = Some(upstream_path);
    let hash = |bytes: &[u8]| {
        ring::digest::digest(&ring::digest::SHA256, bytes)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let expected_cert_hash = hash(cert.der());
    let expected_spki_hash = hash(&rcgen::PublicKeyData::subject_public_key_info(&signing_key));
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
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
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let server = tls;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    (
        server,
        tokio_rustls::TlsConnector::from(Arc::new(tls)),
        expected_cert_hash,
        expected_spki_hash,
    )
}

#[tokio::test]
async fn h2_stream_parser_failures_preserve_a_healthy_tunnel() {
    use crate::observations::{ConsumerKind, Direction, Layer, Limits, Point, Record, State};

    fn frame(kind: u8, flags: u8, id: u32, payload: &[u8]) -> Vec<u8> {
        let mut bytes = (payload.len() as u32).to_be_bytes()[1..].to_vec();
        bytes.extend([kind, flags]);
        bytes.extend(id.to_be_bytes());
        bytes.extend(payload);
        bytes
    }
    async fn read_frame<S: AsyncRead + Unpin>(client: &mut S) -> (u8, u8, u32, Vec<u8>) {
        let mut head = [0; 9];
        timeout(LIMIT, client.read_exact(&mut head))
            .await
            .unwrap()
            .unwrap();
        let length = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let id = u32::from_be_bytes(head[5..9].try_into().unwrap()) & 0x7fff_ffff;
        let mut payload = vec![0; length];
        timeout(LIMIT, client.read_exact(&mut payload))
            .await
            .unwrap()
            .unwrap();
        (head[3], head[4], id, payload)
    }

    let directory = tempfile::tempdir().unwrap();
    let (origin, address) = listener().await;
    let host = if address.is_ipv4() {
        address.ip().to_string()
    } else {
        "localhost".into()
    };
    let authority = format!("{host}:{}", address.port());
    let mut configuration = config(directory.path(), false);
    let (tls, connector, _, _) = owned_h2_tls(directory.path(), &host, &mut configuration);
    let origin_completions = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let completed = origin_completions.clone();
    let (stop_origin, mut origin_stopped) = tokio::sync::oneshot::channel();
    let peer = tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let mut connections = tokio::task::JoinSet::new();
        let mut accepted = 0;
        // Reset streams can cancel upstream initialization during TLS. Keep
        // the listener owned until the independent healthy exchange finishes.
        loop {
            tokio::select! {
                _ = &mut origin_stopped => break,
                result = origin.accept() => {
                    let (stream, _) = result.unwrap();
                    accepted += 1;
                    let connection = accepted;
                    let acceptor = acceptor.clone();
                    let completed = completed.clone();
                    connections.spawn(async move {
                        let stream = match acceptor.accept(stream).await {
                            Ok(stream) => stream,
                            Err(error) => {
                                println!("origin connection {connection}: TLS error {error:?}");
                                assert!(matches!(error.kind(),
                                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::UnexpectedEof
                                ), "unexpected origin TLS error: {error:?}");
                                return;
                            }
                        };
                        println!("origin connection {connection}: TLS complete");
                        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(
                                TokioIo::new(stream),
                                service_fn(move |request: Request<Incoming>| {
                                    let completed = completed.clone();
                                    async move {
                                        assert_eq!(request.method(), "GET");
                                        // Reset uploads must not count as completed requests.
                                        let body = request.into_body().collect().await?.to_bytes();
                                        assert!(body.is_empty());
                                        completed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                        Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                                    }
                                }),
                            )
                            .await
                            .unwrap();
                        println!("origin connection {connection}: HTTP/2 owner joined");
                    });
                }
                result = connections.join_next(), if !connections.is_empty() => {
                    result.unwrap().unwrap();
                }
            }
        }
        while let Some(result) = connections.join_next().await {
            result.unwrap();
        }
        println!(
            "origin listener retained through healthy exchange; joined {accepted} connections"
        );
    });
    let proxy = Proxy::start(configuration).await.unwrap();
    let runtime = proxy.runtime.read().unwrap().clone();
    let observations = &runtime.connection_events().as_ref().unwrap().observations;
    let mut consumer = observations.subscribe(ConsumerKind::Metrics, Limits::default());
    let mut client = UnixStream::connect(directory.path().join("alice.sock"))
        .await
        .unwrap();
    client
        .write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_head(&mut client).await.starts_with(b"HTTP/1.1 200"));
    let mut client = connector
        .connect(
            rustls::pki_types::ServerName::try_from(host).unwrap(),
            client,
        )
        .await
        .unwrap();
    assert_eq!(client.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    client
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    client.write_all(&frame(4, 0, 0, &[])).await.unwrap();
    assert!(authority.len() < 127);
    let mut head = vec![0x82, 0x87, 0x84, 0x01, authority.len() as u8];
    head.extend(authority.as_bytes());
    let mut observed = Vec::new();

    // Two heads fail before service admission. A third request is admitted,
    // then fails the native DATA content-length check. None may complete.
    for (id, length, end_at_head) in [(1, b'1', true), (3, b'x', true), (5, b'1', false)] {
        let mut malformed = head.clone();
        malformed.extend([0x0f, 0x0d, 0x01, length]);
        client
            .write_all(&frame(1, if end_at_head { 5 } else { 4 }, id, &malformed))
            .await
            .unwrap();
        if !end_at_head {
            loop {
                let record = timeout(LIMIT, consumer.recv()).await.unwrap().unwrap();
                let Record::Observation(record) = record.as_ref() else {
                    panic!("canonical loss")
                };
                observed.push(record.clone());
                if record.state == State::ParsedHead && record.protocol_stream_id == Some(id) {
                    break;
                }
            }
            client.write_all(&frame(0, 1, id, b"xx")).await.unwrap();
        }
        loop {
            let (kind, flags, stream, payload) = read_frame(&mut client).await;
            assert_ne!(kind, 7, "unexpected GOAWAY");
            if kind == 4 && flags == 0 {
                client.write_all(&frame(4, 1, 0, &[])).await.unwrap();
            }
            if kind == 3 && stream == id {
                assert_eq!(payload, 1u32.to_be_bytes());
                break;
            }
        }
    }

    // The same PROTOCOL_ERROR reason from the peer is an abort, not a local
    // parser rejection. Wait for admission before resetting this upload.
    let mut pending = head.clone();
    pending.extend([0x0f, 0x0d, 0x01, b'1']);
    client.write_all(&frame(1, 4, 7, &pending)).await.unwrap();
    loop {
        let record = timeout(LIMIT, consumer.recv()).await.unwrap().unwrap();
        let Record::Observation(record) = record.as_ref() else {
            panic!("canonical loss")
        };
        observed.push(record.clone());
        if record.state == State::ParsedHead && record.protocol_stream_id == Some(7) {
            break;
        }
    }
    client
        .write_all(&frame(3, 0, 7, &1u32.to_be_bytes()))
        .await
        .unwrap();
    client.write_all(&frame(1, 5, 9, &head)).await.unwrap();
    let mut body = Vec::new();
    loop {
        let (kind, flags, id, payload) = read_frame(&mut client).await;
        assert_ne!(kind, 7, "unexpected GOAWAY");
        if kind == 0 && id == 9 {
            body.extend(payload);
        }
        if id == 9 && flags & 1 != 0 {
            break;
        }
    }
    assert_eq!(body, b"ok");
    client.shutdown().await.unwrap();
    drop(client);
    stop_origin.send(()).unwrap();
    timeout(LIMIT, peer).await.unwrap().unwrap();
    assert_eq!(
        origin_completions.load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    proxy.shutdown().await;
    let through = observations.next_sequence() - 1;
    while observed.last().is_none_or(|o| o.id.sequence < through) {
        let record = timeout(LIMIT, consumer.recv()).await.unwrap().unwrap();
        let Record::Observation(record) = record.as_ref() else {
            panic!("canonical loss")
        };
        observed.push(record.clone());
    }
    assert!(
        observed
            .iter()
            .all(|o| o.payload.is_none() && o.captured_length == 0)
    );
    let failures: Vec<_> = observed
        .iter()
        .filter(|o| o.state == State::ParseError)
        .collect();
    assert_eq!(
        failures
            .iter()
            .map(|o| o.protocol_stream_id)
            .collect::<Vec<_>>(),
        vec![Some(1), Some(3), Some(5)]
    );
    assert!(failures.iter().all(|o| o.point == Point::RequestParser
        && o.layer == Layer::ProtocolMessage
        && o.direction == Direction::ToProxy));
    assert!(
        !observed
            .iter()
            .any(|o| matches!(o.protocol_stream_id, Some(1 | 3)) && o.state == State::ParsedHead)
    );
    assert_eq!(
        observed
            .iter()
            .filter(|o| o.state == State::Complete && o.layer == Layer::ApplicationContent)
            .map(|o| o.protocol_stream_id)
            .collect::<Vec<_>>(),
        vec![None, Some(9)]
    );
    assert!(
        observed
            .iter()
            .any(|o| o.protocol_stream_id == Some(7) && o.state == State::Dropped)
    );
    let metrics = observations.counters.json()["behaviour"].clone();
    let total = |name: &str| {
        metrics["series"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s[name].as_u64().unwrap())
            .sum::<u64>()
    };
    assert_eq!(total("protocol_parse_failures_total"), 3);
    assert_eq!(total("application_messages_total"), 2);
    assert!(
        metrics["observation_loss_total"]
            .as_object()
            .unwrap()
            .values()
            .all(|v| v == 0)
    );
    cleanup(directory.path());
}

#[tokio::test]
async fn ordinary_h2_inside_owned_tls_logs_inner_exchange_only() {
    let directory = tempfile::tempdir().unwrap();
    let (origin, address) = listener().await;
    let host = match address.ip() {
        std::net::IpAddr::V4(_) => address.ip().to_string(),
        // This request-logger fixture has a canonical hostname boundary for
        // its host field. Keep the physical ::1 listener while using the
        // existing localhost path rather than adding an alias.
        std::net::IpAddr::V6(_) => "localhost".into(),
    };
    let port = address.port();
    let authority = if address.is_ipv4() {
        address.to_string()
    } else {
        format!("{host}:{port}")
    };
    let mut configuration = config(directory.path(), false);
    std::fs::write(
        configuration.policy_file.as_ref().unwrap(),
        json!({
            "permissions":[
                {"action":"network:request","resource":"*","effect":"allow"},
                {"action":"credential:use","resource":format!("{host}/*"),"effect":"allow"}
            ],
            "credential_rules":[{
                "name":"h2-rule",
                "patterns":["key-[a-z]+"],
                "allowed_hosts":[host.clone()],
                "header_names":["authorization"]
            }],
            "addons":{"credential_guard":{"enabled":true,"settings":{"use_default_credential_rules":false}}}
        })
        .to_string(),
    )
    .unwrap();
    let (tls, connector, expected_cert_hash, expected_spki_hash) =
        owned_h2_tls(directory.path(), &host, &mut configuration);
    let peer = tokio::spawn(async move {
        let (stream, _) = origin.accept().await.unwrap();
        let stream = tokio_rustls::TlsAcceptor::from(Arc::new(tls))
            .accept(stream)
            .await
            .unwrap();
        assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        let multiplex = Arc::new(tokio::sync::Barrier::new(3));
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(
                TokioIo::new(stream),
                service_fn(move |request: Request<Incoming>| {
                    let multiplex = multiplex.clone();
                    async move {
                        assert_eq!(request.version(), hyper::Version::HTTP_2);
                        assert_eq!(
                            request.into_body().collect().await.unwrap().to_bytes(),
                            Bytes::from_static(b"request body")
                        );
                        multiplex.wait().await;
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                            b"response body",
                        ))))
                    }
                }),
            )
            .await
            .unwrap();
    });
    let mut proxy = Proxy::start(configuration.clone()).await.unwrap();
    let runtime = proxy.runtime.read().unwrap().clone();
    let observations = runtime
        .connection_events()
        .as_ref()
        .unwrap()
        .observations
        .clone();
    let mut consumer = observations.subscribe(
        crate::observations::ConsumerKind::Metrics,
        crate::observations::Limits::default(),
    );
    let mut client = UnixStream::connect(directory.path().join("alice.sock"))
        .await
        .unwrap();
    client
        .write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_head(&mut client).await.starts_with(b"HTTP/1.1 200"));
    let client = connector
        .connect(
            rustls::pki_types::ServerName::try_from(host.clone()).unwrap(),
            client,
        )
        .await
        .unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client))
            .await
            .unwrap();
    let driver = tokio::spawn(connection);
    let requests = (0..3).map(|_| {
        let mut sender = sender.clone();
        let authority = &authority;
        async move {
            let request = Request::builder()
                .method("POST")
                .uri(format!("https://{authority}/h2?private=query"))
                .header("Authorization", "Bearer key-h2")
                .body(Full::new(Bytes::from_static(b"request body")))
                .unwrap();
            let reply = timeout(LIMIT, sender.send_request(request))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(reply.status(), 200);
            assert_eq!(
                reply.into_body().collect().await.unwrap().to_bytes(),
                Bytes::from_static(b"response body")
            );
        }
    });
    futures_util::future::join_all(requests).await;

    // Reload the policy while the owned H2 tunnel remains alive. The next H2
    // stream is denied by credential policy before a second origin accept or
    // any request body is delivered.
    std::fs::write(
        configuration.policy_file.as_ref().unwrap(),
        json!({
            "permissions":[
                {"action":"network:request","resource":"*","effect":"allow"},
                {"action":"credential:use","resource":format!("{host}/*"),"effect":"deny"}
            ],
            "credential_rules":[{
                "name":"h2-rule",
                "patterns":["key-[a-z]+"],
                "allowed_hosts":[host.clone()],
                "header_names":["authorization"]
            }],
            "addons":{"credential_guard":{"enabled":true,"settings":{"use_default_credential_rules":false}}}
        })
        .to_string(),
    )
    .unwrap();
    proxy.reload(configuration).await.unwrap();
    let denied = Request::builder()
        .method("POST")
        .uri(format!("https://{authority}/h2-denied"))
        .header("Authorization", "Bearer key-h2")
        .body(Full::new(Bytes::from_static(b"blocked-h2-body")))
        .unwrap();
    let denied = timeout(LIMIT, sender.send_request(denied))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(denied.status(), 403);
    let denied_body = denied.into_body().collect().await.unwrap().to_bytes();
    assert!(
        !denied_body
            .windows(b"key-h2".len())
            .any(|window| window == b"key-h2")
    );
    drop(sender);
    timeout(LIMIT, driver).await.unwrap().unwrap().unwrap();
    timeout(LIMIT, peer).await.unwrap().unwrap();
    proxy.shutdown().await;
    let through = observations.next_sequence() - 1;
    let mut observed = Vec::new();
    loop {
        let record = timeout(LIMIT, consumer.recv()).await.unwrap().unwrap();
        match record.as_ref() {
            crate::observations::Record::Observation(record) => {
                let sequence = record.id.sequence;
                observed.push(record.clone());
                if sequence == through {
                    break;
                }
            }
            crate::observations::Record::Gap(_) => panic!("unexpected loss in bounded TLS fixture"),
        }
    }
    use crate::observations::{Direction, Layer, Point, State};
    let clear: Vec<_> = observed
        .iter()
        .filter(|o| {
            o.point == Point::ClientTls
                && o.state == State::Chunk
                && o.direction == Direction::ToProxy
        })
        .collect();
    assert!(!clear.is_empty());
    for chunk in clear {
        let parent = chunk.input_span.as_ref().unwrap();
        assert_eq!(parent.layer, Layer::TransportStream);
        assert!(!parent.parser_consumed);
        assert!(
            observed
                .iter()
                .any(|o| o.id == parent.observed_through && o.point == Point::AgentUds)
        );
    }
    let heads: Vec<_> = observed
        .iter()
        .filter(|o| o.state == State::ParsedHead && o.protocol_stream_id.is_some())
        .collect();
    assert_eq!(heads.len(), 4);
    let stream_ids: std::collections::HashSet<_> = heads
        .iter()
        .map(|o| o.protocol_stream_id.unwrap())
        .collect();
    assert_eq!(stream_ids.len(), 4);
    for head in heads {
        let input = head.input_span.as_ref().unwrap();
        assert_eq!(input.layer, Layer::TlsCleartext);
        assert_eq!(input.point, Point::ClientTls);
        assert!(observed.iter().any(|o| o.id == input.observed_through));
    }
    let h2_completions = observed
        .iter()
        .filter(|o| o.state == State::Complete && o.protocol_stream_id.is_some())
        .count();
    assert!(h2_completions >= 3);
    let behaviour = observations.counters.json()["behaviour"].clone();
    let unavailable: u64 = behaviour["series"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            row["chunks_per_application_message_unavailable_total"]
                .as_u64()
                .unwrap()
        })
        .sum();
    assert_eq!(unavailable, h2_completions as u64);
    assert_eq!(
        behaviour["series"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["application_messages_total"].as_u64().unwrap())
            .sum::<u64>(),
        (h2_completions + 1) as u64,
        "parsed CONNECT and completed HTTP/2 requests"
    );
    assert!(observed.iter().all(|o| o.captured_length == 0));
    let encoded = serde_json::to_string(&observed).unwrap();
    for content in ["request body", "response body", "key-h2", "private=query"] {
        assert!(!encoded.contains(content));
    }
    cleanup(directory.path());
    assert_eq!(stats(&runtime), expected_stats(3, 0, 3));
    let rows = records(directory.path());
    let traffic: Vec<_> = rows
        .iter()
        .filter(|row| row["event"] == "traffic.request" || row["event"] == "traffic.response")
        .collect();
    assert_eq!(traffic.len(), 6);
    for request in traffic
        .iter()
        .filter(|row| row["event"] == "traffic.request")
    {
        check_event(request, "alice", &host, "/h2", false, 12, true);
        let response = traffic
            .iter()
            .find(|row| {
                row["event"] == "traffic.response" && row["request_id"] == request["request_id"]
            })
            .unwrap();
        check_event(response, "alice", &host, "/h2", true, 13, true);
    }
    let credentials: Vec<_> = rows
        .iter()
        .filter(|row| row["event"] == "security.credential_guard")
        .collect();
    assert_eq!(credentials.len(), 4);
    assert!(
        credentials[..3]
            .iter()
            .all(|row| row["decision"] == "allow" && row["agent"] == "alice")
    );
    assert_eq!(credentials[3]["decision"], "deny");
    assert_eq!(credentials[3]["agent"], "alice");
    owned_egress(directory.path(), &host, port, 1);
    let rows = crate::connection_events::test_support::records(&runtime, directory.path());
    crate::connection_events::test_support::assert_pairs(&rows);
    let clients =
        crate::connection_events::test_support::connections(&rows, "client_to_proxy", "terminal");
    let servers =
        crate::connection_events::test_support::connections(&rows, "proxy_to_upstream", "terminal");
    assert_eq!(clients.len(), 1);
    for connection in clients.iter().chain(servers.iter()) {
        if connection["state"] == "failed" {
            assert!(
                connection["error"].is_string(),
                "a transport error must retain its category"
            );
        }
    }
    assert_eq!(
        servers.len(),
        1,
        "three H2 streams and CONNECT share the actual upstream"
    );
    let hello = &clients[0]["tls_client_hello"];
    assert_eq!(hello["alpn_offers"], json!(["h2"]));
    assert_eq!(hello["ja3"].as_str().unwrap().len(), 32);
    assert!(hello["ja4"].as_str().unwrap().starts_with("t13"));
    assert_eq!(servers[0]["tls_sessions"].as_array().unwrap().len(), 1);
    let session = &servers[0]["tls_sessions"][0];
    assert_eq!(session["peer"], "origin");
    assert_eq!(session["version"], "TLSv1_3");
    assert!(session["cipher"].as_str().unwrap().starts_with("TLS13_"));
    assert_eq!(session["alpn"], "h2");
    assert_eq!(session["handshake_kind"], "Full");
    assert_eq!(
        session["leaf_certificate"]["cert_sha256"],
        expected_cert_hash
    );
    assert_eq!(
        session["leaf_certificate"]["spki_sha256"],
        expected_spki_hash
    );
    // One client hello and one upstream TLS session (server_hello is folded into
    // terminal close record rather than emitting an extra intermediate update).
    assert_eq!(
        rows.iter()
            .filter(
                |row| row["event"] == "network.connection" && row["details"]["state"] == "updated"
            )
            .count(),
        2
    );
    if host.parse::<std::net::IpAddr>().is_ok() {
        assert!(servers[0]["tls_server_name"].is_null());
    } else {
        assert_eq!(servers[0]["tls_server_name"], host);
    }
    let flows: Vec<_> = rows
        .iter()
        .filter(|row| row["event"] == "traffic.flow")
        .collect();
    assert_eq!(
        flows.len(),
        5,
        "CONNECT, three upstream streams and one local denial"
    );
    assert_eq!(
        flows
            .iter()
            .filter(|flow| flow["details"]["server_connection_id"] == servers[0]["connection_id"])
            .count(),
        4
    );
    assert_eq!(
        flows
            .iter()
            .filter(|flow| flow["details"]["server_connection_id"].is_null())
            .count(),
        1
    );
    for flow in flows {
        assert_eq!(
            flow["details"]["client_connection_id"],
            clients[0]["connection_id"]
        );
        assert_eq!(flow["details"]["runtime_id"], clients[0]["runtime_id"]);
    }
}

#[tokio::test]
async fn network_security_events_precede_traffic_and_use_trusted_uds_identity() {
    for mode in ["deny", "prompt", "warn", "homoglyph"] {
        let directory = tempfile::tempdir().unwrap();
        let (origin, address) = listener().await;
        let endpoint_host = address.ip().to_string();
        let port = address.port();
        let mut configuration = config(directory.path(), false);
        configuration.network_guard_block = mode != "warn";
        let policy = configuration.policy_file.as_ref().unwrap();
        std::fs::write(
            policy,
            json!({"permissions":[{
                "action":"network:request","resource":"*",
                "effect":if mode == "prompt" {"prompt"} else {"deny"}
            }]})
            .to_string(),
        )
        .unwrap();
        let proxy = Proxy::start(configuration).await.unwrap();
        let runtime = proxy.runtime.read().unwrap().clone();
        let origin = Arc::new(origin);
        let peer = if mode == "warn" {
            let origin = origin.clone();
            Some(tokio::spawn(async move {
                for _ in 0..2 {
                    let (mut stream, _) = timeout(LIMIT, origin.accept()).await.unwrap().unwrap();
                    let head = read_head(&mut stream).await;
                    let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
                    assert!(!head.contains("forged-id"));
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await
                        .unwrap();
                }
            }))
        } else {
            None
        };
        let host = if mode == "homoglyph" {
            "xn--pi-6kc.invalid"
        } else {
            &endpoint_host
        };
        let authority = if mode == "homoglyph" {
            format!("{host}:{port}")
        } else {
            address.to_string()
        };
        let mut ids = Vec::new();
        for agent in ["alice", "bob"] {
            let mut stream = UnixStream::connect(directory.path().join(format!("{agent}.sock")))
                .await
                .unwrap();
            stream.write_all(format!("GET http://{authority}/owned?private=query HTTP/1.1\r\nHost: logical.invalid\r\nX-SafeYolo-Agent: forged-agent\r\nX-SafeYolo-Request-Id: forged-id\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
            let mut reply = Vec::new();
            timeout(LIMIT, stream.read_to_end(&mut reply))
                .await
                .unwrap()
                .unwrap();
            let reply = String::from_utf8(reply).unwrap();
            let status = match mode {
                "warn" => 200,
                "prompt" => 428,
                _ => 403,
            };
            assert!(
                reply.starts_with(&format!("HTTP/1.1 {status}")),
                "{mode}: {reply}"
            );
            let id = reply
                .lines()
                .find_map(|line| {
                    line.split_once(':')
                        .filter(|(name, _)| name.eq_ignore_ascii_case("x-safeyolo-request-id"))
                        .map(|(_, value)| value.trim().to_owned())
                })
                .unwrap();
            assert!(id.starts_with("req-") && id.len() == 36);
            ids.push(id);
        }
        if let Some(peer) = peer {
            timeout(LIMIT, peer).await.unwrap().unwrap();
        } else {
            assert!(
                timeout(Duration::from_millis(20), origin.accept())
                    .await
                    .is_err()
            );
        }
        proxy.shutdown().await;
        let rows = records(directory.path());
        for (index, agent) in ["alice", "bob"].iter().enumerate() {
            let related: Vec<_> = rows
                .iter()
                .filter(|row| row["request_id"] == ids[index])
                .collect();
            assert_eq!(
                related.len(),
                if mode == "warn" { 4 } else { 3 },
                "{mode}: {rows:?}"
            );
            let security = related[0];
            assert_eq!(security["event"], "security.network_guard");
            assert_eq!(security["kind"], "security");
            assert_eq!(security["addon"], "network-guard");
            assert_eq!(security["agent"], *agent);
            assert_eq!(
                security["host"],
                if mode == "homoglyph" {
                    "аpi.invalid"
                } else {
                    host
                }
            );
            assert_eq!(security["details"]["method"], "GET");
            assert_eq!(security["details"]["port"], port);
            assert_eq!(security["details"]["attribution"], attribution(agent));
            assert_eq!(
                security["decision"],
                match mode {
                    "prompt" => "require_approval",
                    "warn" => "warn",
                    _ => "deny",
                }
            );
            assert_eq!(
                security["severity"],
                match mode {
                    "homoglyph" => "critical",
                    "prompt" => "medium",
                    _ => "high",
                }
            );
            assert_eq!(security["schema_version"], 2);
            if mode == "prompt" {
                let key: Value =
                    serde_json::from_str(security["approval"]["key"].as_str().unwrap()).unwrap();
                assert_eq!(key, json!([agent, host, port]));
            } else {
                assert!(security.get("approval").is_none());
            }
            assert_eq!(related[1]["event"], "traffic.request");
            assert_eq!(related[2]["event"], "traffic.response");
            if mode == "warn" {
                assert!(related[2]["details"].get("blocked_by").is_none());
                assert_eq!(related[3]["event"], "traffic.response_progress");
                assert_eq!(related[3]["agent"], *agent);
                assert_eq!(related[3]["details"]["phase"], "terminal");
            } else {
                assert_eq!(related[2]["details"]["blocked_by"], "network-guard");
            }
        }
        assert_eq!(runtime.network_guard().stats().unwrap().checks, 2);
        let encoded = std::fs::read_to_string(directory.path().join("audit.jsonl")).unwrap();
        assert!(!encoded.contains("forged") && !encoded.contains("private=query"));
    }
}

#[tokio::test]
async fn consolidated_default_emits_single_flow_completion_without_verbose_request_records() {
    let directory = tempfile::tempdir().unwrap();
    let mut cfg = config(directory.path(), false);
    cfg.audit_log_request_start = false;
    let proxy = Proxy::start(cfg).await.unwrap();
    let runtime = proxy.runtime.read().unwrap().clone();
    let (origin, address) = listener().await;
    let peer = tokio::spawn(async move {
        let (mut stream, _) = timeout(LIMIT, origin.accept()).await.unwrap().unwrap();
        assert_eq!(origin_request(&mut stream).await, b"hi");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });
    let reply = send(
        &directory.path().join("alice.sock"),
        address,
        "/consolidated?secret=excluded",
        b"hi",
        "identity",
    )
    .await;
    assert!(reply.starts_with(b"HTTP/1.1 200"));
    assert!(reply.ends_with(b"ok"));
    timeout(LIMIT, peer).await.unwrap().unwrap();
    assert_eq!(runtime.active_requests().snapshot(10)["count"], 0);
    proxy.shutdown().await;
    cleanup(directory.path());
    assert_eq!(stats(&runtime), expected_stats(1, 0, 1));
    let rows: Vec<Value> = std::fs::read_to_string(directory.path().join("audit.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let flows: Vec<_> = rows
        .iter()
        .filter(|row| row["event"] == "traffic.flow")
        .collect();
    assert_eq!(flows.len(), 1);
    assert_eq!(flows[0]["details"]["method"], "POST");
    assert_eq!(flows[0]["details"]["path"], "/consolidated");
    assert_eq!(flows[0]["details"]["prepared_status"], 200);
    assert_eq!(flows[0]["details"]["upstream_status"], 200);
    assert!(flows[0]["details"]["ms"].is_number());
    for suppressed in [
        "traffic.request",
        "traffic.response",
        "traffic.request_outcome",
        "traffic.response_progress",
        "traffic.egress",
        "security.network_guard.evaluated",
        "security.credential_guard.evaluated",
    ] {
        assert!(
            !rows.iter().any(|row| row["event"] == suppressed),
            "unexpected verbose record {suppressed} emitted in consolidated default mode"
        );
    }
}

#[tokio::test]
async fn latency_separates_upstream_headers_and_buffered_body_from_proxy_work() {
    for durable_start in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let mut cfg = config(directory.path(), false);
        cfg.audit_log_request_start = durable_start;
        let policy_path = directory.path().join("policy.json");
        let mut policy: Value =
            serde_json::from_slice(&std::fs::read(&policy_path).unwrap()).unwrap();
        policy["scan_patterns"] = json!([{
            "name":"response-marker", "pattern":"ok", "scope":["body"],
            "target":"response", "action":"log"
        }]);
        std::fs::write(&policy_path, policy.to_string()).unwrap();
        cfg.inspection = Some(crate::Inspection {
            policy_file: policy_path,
            block_request: false,
            block_response: false,
            block_websocket_request: false,
            block_websocket_response: false,
        });
        let proxy = Proxy::start(cfg).await.unwrap();
        let runtime = proxy.runtime.read().unwrap().clone();
        assert_eq!(
            runtime.proxy_latency().json()["request_overhead"]["count"],
            0
        );
        let (origin, address) = listener().await;
        let delay = Duration::from_millis(400);
        let peer = tokio::spawn(async move {
            let (mut stream, _) = timeout(LIMIT, origin.accept()).await.unwrap().unwrap();
            assert_eq!(origin_request(&mut stream).await, b"hi");
            tokio::time::sleep(delay).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            tokio::time::sleep(delay).await;
            stream.write_all(b"ok").await.unwrap();
        });
        let reply = send(
            &directory.path().join("alice.sock"),
            address,
            "/latency",
            b"hi",
            "identity",
        )
        .await;
        assert!(reply.starts_with(b"HTTP/1.1 200"));
        assert!(reply.ends_with(b"ok"));
        timeout(LIMIT, peer).await.unwrap().unwrap();
        assert_eq!(runtime.active_requests().snapshot(10)["count"], 0);
        let latency = runtime.proxy_latency().json();
        println!("latency with durable_start={durable_start}: {latency}");
        for stage in ["request_overhead", "upstream_ttfb", "response_overhead"] {
            assert_eq!(latency[stage]["count"], 1, "{stage}: {latency}");
        }
        let delay_ms = delay.as_secs_f64() * 1000.;
        assert!(latency["upstream_ttfb"]["max_ms"].as_f64().unwrap() >= delay_ms);
        assert!(latency["request_overhead"]["max_ms"].as_f64().unwrap() < delay_ms);
        assert!(latency["response_overhead"]["max_ms"].as_f64().unwrap() < delay_ms);
        proxy.shutdown().await;
        cleanup(directory.path());
        assert_eq!(stats(&runtime), expected_stats(1, 0, 1));
        let rows: Vec<Value> = std::fs::read_to_string(directory.path().join("audit.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(
            rows.iter().any(|row| {
                row["event"] == "security.pattern_scanner"
                    && row["details"]["direction"] == "response"
            }),
            "response body scanner was not reached: {rows:?}"
        );
        assert_eq!(
            rows.iter()
                .filter(|row| row["event"] == "traffic.flow")
                .count(),
            1,
            "terminal flow with durable_start={durable_start}: {rows:?}"
        );
        assert_eq!(
            rows.iter()
                .filter(|row| {
                    row["event"] == "traffic.request" && row["details"]["phase"] == "start"
                })
                .count(),
            usize::from(durable_start),
            "durable request start: {rows:?}"
        );
        assert_eq!(
            rows.iter().any(|row| row["event"] == "traffic.response"),
            durable_start,
            "verbose response record: {rows:?}"
        );
    }
}

#[tokio::test]
async fn durable_request_start_precedes_origin_headers_and_failed_sink_prevents_forwarding() {
    for failed in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let cfg = config(directory.path(), false);
        if failed {
            std::fs::create_dir(directory.path().join("audit.jsonl")).unwrap();
        }
        let proxy = Proxy::start(cfg).await.unwrap();
        let (origin, address) = listener().await;
        let path = directory.path().join("audit.jsonl");
        let peer = tokio::spawn(async move {
            if failed {
                assert!(
                    timeout(Duration::from_millis(100), origin.accept())
                        .await
                        .is_err(),
                    "failed durable logging must prevent upstream contact"
                );
            } else {
                let (mut stream, _) = timeout(LIMIT, origin.accept()).await.unwrap().unwrap();
                read_head(&mut stream).await;
                let rows = std::fs::read_to_string(path).unwrap();
                let start: Value = rows
                    .lines()
                    .map(|line| crate::audit::parse_record(line).unwrap())
                    .find(|row| row["event"] == "traffic.request")
                    .unwrap();
                assert_eq!(start["details"]["phase"], "start");
                assert!(start["request_id"].as_str().unwrap().starts_with("req-"));
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            }
        });
        let reply = send(
            &directory.path().join("alice.sock"),
            address,
            "/durable",
            b"",
            "identity",
        )
        .await;
        assert!(reply.starts_with(if failed {
            b"HTTP/1.1 502"
        } else {
            b"HTTP/1.1 200"
        }));
        timeout(LIMIT, peer).await.unwrap().unwrap();
        proxy.shutdown().await;
        cleanup(directory.path());
    }
}

#[tokio::test]
async fn consolidated_empty_response_keeps_measured_diagnosis_without_verbose_records() {
    let directory = tempfile::tempdir().unwrap();
    let mut cfg = config(directory.path(), false);
    cfg.audit_log_request_start = false;
    let proxy = Proxy::start(cfg).await.unwrap();
    let (origin, address) = listener().await;
    let peer = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        assert!(origin_request(&mut stream).await.is_empty());
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });
    assert!(
        send(
            &directory.path().join("alice.sock"),
            address,
            "/empty",
            b"",
            "identity"
        )
        .await
        .starts_with(b"HTTP/1.1 200")
    );
    timeout(LIMIT, peer).await.unwrap().unwrap();
    proxy.shutdown().await;
    let rows = std::fs::read_to_string(directory.path().join("audit.jsonl")).unwrap();
    let mut observations = safeyolo_audit_log::diagnostic::Observations::default();
    let mut flows = 0;
    for line in rows.lines() {
        let row = crate::audit::parse_record(line).unwrap();
        assert_ne!(row["event"], "traffic.response_progress");
        if row["event"] == "traffic.flow" {
            flows += 1;
            assert_eq!(row["details"]["response_bytes"], 0);
            assert_eq!(
                row["details"]["response_progress"]["upstream_protocol"],
                "complete"
            );
            assert_eq!(
                row["details"]["response_progress"]["downstream_body"],
                "complete"
            );
        }
        observations.push(&row);
    }
    assert_eq!(flows, 1);
    let diagnoses = observations.diagnoses();
    let empty = diagnoses
        .iter()
        .find(|row| row["id"] == "response.empty")
        .unwrap();
    assert_eq!(empty["client_receipt"], "unknown");
    assert_eq!(empty["application_completion"], "unknown");
}

#[tokio::test]
async fn active_stream_survives_headers_and_clears_on_eof_error_or_cancellation() {
    for ending in ["complete", "truncated", "cancel"] {
        let directory = tempfile::tempdir().unwrap();
        let mut cfg = config(directory.path(), false);
        cfg.audit_log_request_start = false;
        let proxy = Proxy::start(cfg).await.unwrap();
        let runtime = proxy.runtime.read().unwrap().clone();
        let (origin, address) = listener().await;
        let (release, released) = tokio::sync::oneshot::channel();
        let peer = tokio::spawn(async move {
            let (mut stream, _) = origin.accept().await.unwrap();
            assert!(origin_request(&mut stream).await.is_empty());
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfi")
                .await
                .unwrap();
            released.await.unwrap();
            if ending == "complete" {
                stream.write_all(b"nal").await.unwrap();
            }
            if ending == "cancel" {
                let mut rest = Vec::new();
                timeout(LIMIT, stream.read_to_end(&mut rest))
                    .await
                    .unwrap()
                    .unwrap();
            }
        });
        let mut client = start_request(
            &directory.path().join("alice.sock"),
            address,
            "/active",
            0,
            "identity",
        )
        .await;
        assert!(read_head(&mut client).await.starts_with(b"HTTP/1.1 200"));
        let mut first = [0; 2];
        client.read_exact(&mut first).await.unwrap();
        let active = runtime.active_requests().snapshot(10);
        assert_eq!(
            active["count"], 1,
            "a live response must remain visible after headers"
        );
        assert_eq!(active["requests"][0]["stage"], "response");
        if ending == "cancel" {
            drop(client);
            release.send(()).unwrap();
        } else {
            release.send(()).unwrap();
            let mut rest = Vec::new();
            let result = timeout(LIMIT, client.read_to_end(&mut rest)).await.unwrap();
            if ending == "complete" {
                result.unwrap();
                assert_eq!(rest, b"nal");
            }
        }
        timeout(LIMIT, peer).await.unwrap().unwrap();
        timeout(LIMIT, async {
            while runtime.active_requests().snapshot(1)["count"] != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        proxy.shutdown().await;
        cleanup(directory.path());
    }
}

#[tokio::test]
async fn pooled_shutdown_submits_terminal_network_records_before_audit_stops() {
    let directory = tempfile::tempdir().unwrap();
    let mut cfg = config(directory.path(), false);
    cfg.audit_log_request_start = false;
    let proxy = Proxy::start(cfg).await.unwrap();
    let runtime = proxy.runtime.read().unwrap().clone();
    let (origin, address) = listener().await;
    let peer = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        assert!(origin_request(&mut stream).await.is_empty());
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        let mut rest = Vec::new();
        timeout(LIMIT, stream.read_to_end(&mut rest))
            .await
            .unwrap()
            .unwrap();
    });
    assert!(
        send(
            &directory.path().join("alice.sock"),
            address,
            "/pooled",
            b"",
            "identity"
        )
        .await
        .ends_with(b"ok")
    );
    assert_eq!(crate::http::pool(&runtime).idle_len(), 1);
    proxy.shutdown().await;
    timeout(LIMIT, peer).await.unwrap().unwrap();
    let rows: Vec<Value> = std::fs::read_to_string(directory.path().join("audit.jsonl"))
        .unwrap()
        .lines()
        .map(|line| crate::audit::parse_record(line).unwrap())
        .collect();
    crate::connection_events::test_support::assert_pairs(&rows);
    assert_eq!(
        crate::connection_events::test_support::connections(&rows, "proxy_to_upstream", "terminal")
            .len(),
        1
    );
    assert_eq!(runtime.audit().pending_count().unwrap(), 0);
}
