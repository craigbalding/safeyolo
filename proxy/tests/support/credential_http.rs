use safeyolo_http_proxy::start_proxy;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full};
use hyper::{Request, Uri, body::Incoming, service::service_fn};
use hyper_util::{rt::TokioExecutor, rt::TokioIo};
use safeyolo_proxy::{AgentListener, Config, Inspection};
use serde_json::{Value, json};
use std::{
    convert::Infallible,
    io::Write,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UnixStream},
    sync::Notify,
};

fn config(
    directory: &TempDir,
    policy: &std::path::Path,
    socket: &std::path::Path,
    block: bool,
) -> Config {
    let token = directory.path().join("admin-token");
    std::fs::write(token, b"credential-http-admin").unwrap();
    Config {
        native_product: false,
        ingress_bindings: vec![],
        native_settings: None,
        native_config_dir: None,
        native_config_path: None,
        listeners: vec![
            AgentListener {
                agent_id: "alice".into(),
                socket_path: socket.to_owned(),
                source_id: None,
            },
            AgentListener {
                agent_id: "bob".into(),
                socket_path: directory.path().join("bob.sock"),
                source_id: None,
            },
        ],
        data_dir: Some(directory.path().join("data")),
        policy_file: Some(policy.to_owned()),
        gateway_builtin_services_dir: None,
        gateway_services_dir: None,
        network_guard_enabled: true,
        network_guard_block: true,
        network_guard_homoglyph: true,
        credential_guard_block: block,
        circuit_breaker_enabled: true,
        circuit_state_file: None,
        agent_api_enabled: false,
        test_context_block: true,
        test_context_inject_declared: false,
        test_context_declared_ttl: json!(900),
        sse_streaming_enabled: true,
        sse_stream_json: false,
        flow_store_enabled: false,
        flow_store_db_path: directory.path().join("flows.sqlite3"),
        flow_pruner_max: 5000,
        flow_pruner_max_body_bytes: 1024 * 1024 * 1024,
        admin_port: Some(0),
        admin_api_token_file: Some(directory.path().join("admin-token")),
        admin_shield_extra_ports: String::new(),
        readiness_file: directory.path().join("ready.json"),
        reload_id: None,
        audit_log_path: Some(directory.path().join("audit.jsonl")),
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
        via_token: Some("credential-http-test".into()),
        inspection: None,
        collaboration: Default::default(),
        resource_diagnostics: Default::default(),
    }
}

struct H2TestTls {
    proxy_ca: rustls::pki_types::CertificateDer<'static>,
    origin_certificate: rustls::pki_types::CertificateDer<'static>,
    origin_private_key: Vec<u8>,
}

fn configure_h2_test_tls(
    directory: &TempDir,
    proxy_config: &mut Config,
    server_name: &str,
) -> H2TestTls {
    let proxy_ca = {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let ca = params.self_signed(&key).unwrap();
        std::fs::write(
            directory.path().join("mitmproxy-ca.pem"),
            format!("{}{}", key.serialize_pem(), ca.pem()),
        )
        .unwrap();
        proxy_config.tls_ca_file = Some(directory.path().join("mitmproxy-ca.pem"));
        ca.der().clone()
    };
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec![server_name.into()]).unwrap();
    std::fs::write(directory.path().join("upstream.pem"), cert.pem()).unwrap();
    proxy_config.upstream_ca_file = Some(directory.path().join("upstream.pem"));
    H2TestTls {
        proxy_ca,
        origin_certificate: cert.der().clone(),
        origin_private_key: signing_key.serialize_der(),
    }
}

fn h2_origin_tls(tls: &H2TestTls) -> rustls::ServerConfig {
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![tls.origin_certificate.clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(tls.origin_private_key.clone()).into(),
    )
    .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    config
}

async fn connect_h2_through_proxy(
    socket: &std::path::Path,
    authority: &str,
    server_name: &str,
    proxy_ca: rustls::pki_types::CertificateDer<'static>,
) -> tokio_rustls::client::TlsStream<UnixStream> {
    let mut upstream = UnixStream::connect(socket).await.unwrap();
    upstream
        .write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut connect_reply = Vec::new();
    while !connect_reply.ends_with(b"\r\n\r\n") {
        connect_reply.push(upstream.read_u8().await.unwrap());
    }
    assert!(
        connect_reply.starts_with(b"HTTP/1.1 200"),
        "{connect_reply:?}"
    );

    let mut roots = rustls::RootCertStore::empty();
    roots.add(proxy_ca).unwrap();
    let mut client_config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    client_config.alpn_protocols = vec![b"h2".to_vec()];
    let tls_stream = tokio_rustls::TlsConnector::from(Arc::new(client_config))
        .connect(
            rustls::pki_types::ServerName::try_from(server_name.to_owned()).unwrap(),
            upstream,
        )
        .await
        .unwrap();
    assert_eq!(
        tls_stream.get_ref().1.alpn_protocol(),
        Some(b"h2".as_slice())
    );
    tls_stream
}

async fn stats(directory: &TempDir) -> Value {
    let ready: Value =
        serde_json::from_slice(&std::fs::read(directory.path().join("ready.json")).unwrap())
            .unwrap();
    let port = ready["admin_port"].as_u64().unwrap() as u16;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream
        .write_all(
            b"GET /stats HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer credential-http-admin\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).await.unwrap();
    let split = bytes
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .unwrap();
    assert!(
        std::str::from_utf8(&bytes[..split])
            .unwrap()
            .contains(" 200 ")
    );
    serde_json::from_slice(&bytes[split + 4..]).unwrap()
}

async fn raw_admin_exchange(directory: &TempDir, request: &[u8]) -> Vec<u8> {
    let ready: Value =
        serde_json::from_slice(&std::fs::read(directory.path().join("ready.json")).unwrap())
            .unwrap();
    let port = ready["admin_port"].as_u64().unwrap() as u16;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).await.unwrap();
    bytes
}

async fn set_mode(config: &Config, addon: &str, mode: &str) {
    let ready: Value =
        serde_json::from_slice(&std::fs::read(&config.readiness_file).unwrap()).unwrap();
    let port = ready["admin_port"].as_u64().unwrap() as u16;
    let body = format!(r#"{{"mode":"{mode}"}}"#);
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request = format!(
        "PUT /plugins/{addon}/mode HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
         Authorization: Bearer credential-http-admin\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let status = std::str::from_utf8(&response)
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap();
    assert_eq!(status, "200", "operator mode update failed: {response:?}");
}

async fn origin(listener: TcpListener, seen: Arc<Mutex<Vec<Vec<u8>>>>, ready: Arc<Notify>) {
    loop {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let seen = seen.clone();
        let ready = ready.clone();
        tokio::spawn(async move {
            let mut request = Vec::new();
            let mut buffer = [0_u8; 4096];
            loop {
                let Ok(size) = socket.read(&mut buffer).await else {
                    return;
                };
                if size == 0 {
                    return;
                }
                request.extend_from_slice(&buffer[..size]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let chunked = request
                .windows(b"/chunked".len())
                .any(|window| window == b"/chunked");
            seen.lock().unwrap().push(request);
            ready.notify_one();
            let body = b"origin-ok";
            if chunked {
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n8\r\norigin-ok\r\n0\r\n\r\n",
                    )
                    .await;
            } else {
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.write_all(body).await;
            }
        });
    }
}

/// Capture a complete ordinary HTTP/1 request at the controlled origin. The
/// existing origin helper intentionally stops at the head because most guard
/// cases have no body; this owner is used where the forwarding assertion must
/// compare the application bytes exactly.
async fn full_origin(listener: TcpListener, seen: Arc<Mutex<Vec<Vec<u8>>>>, ready: Arc<Notify>) {
    loop {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let seen = seen.clone();
        let ready = ready.clone();
        tokio::spawn(async move {
            let mut request = Vec::new();
            let mut buffer = [0_u8; 4096];
            let header_end = loop {
                let Ok(size) = socket.read(&mut buffer).await else {
                    return;
                };
                if size == 0 {
                    return;
                }
                request.extend_from_slice(&buffer[..size]);
                if let Some(position) = request.windows(4).position(|window| window == b"\r\n\r\n")
                {
                    break position + 4;
                }
            };
            let content_length = std::str::from_utf8(&request[..header_end])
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
            while request.len() < header_end + content_length {
                let Ok(size) = socket.read(&mut buffer).await else {
                    return;
                };
                if size == 0 {
                    return;
                }
                request.extend_from_slice(&buffer[..size]);
            }
            seen.lock().unwrap().push(request);
            ready.notify_one();
            let body = b"origin-ok";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.write_all(body).await;
        });
    }
}

async fn wait_for_seen(seen: &Arc<Mutex<Vec<Vec<u8>>>>, count: usize) {
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while seen.lock().unwrap().len() < count {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
}

async fn send(
    sender: &mut hyper::client::conn::http1::SendRequest<Empty<Bytes>>,
    uri: Uri,
    credential: &str,
) -> hyper::Response<hyper::body::Incoming> {
    let request = Request::builder()
        .method("GET")
        .uri(uri)
        .header("Authorization", credential)
        // Keep this duplicate ordinary; a short Bearer now needs approval.
        .header("authorization", "duplicate")
        .header("Connection", "keep-alive, x-remove")
        .header("X-Remove", "header-canary")
        .header("X-SafeYolo-Trace", "1")
        .body(Empty::new())
        .unwrap();
    sender.send_request(request).await.unwrap()
}

async fn raw_exchange(socket: &std::path::Path, request: &[u8]) -> Vec<u8> {
    let mut stream = UnixStream::connect(socket).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    response
}

async fn raw_round_trip(socket: &std::path::Path, request: &[u8]) -> Vec<u8> {
    let mut stream = UnixStream::connect(socket).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let mut buffer = [0_u8; 4096];
            let size = stream.read(&mut buffer).await.unwrap();
            if size == 0 {
                break;
            }
            response.extend_from_slice(&buffer[..size]);
            if response
                .windows(b"origin-ok".len())
                .any(|window| window == b"origin-ok")
                || response.starts_with(b"HTTP/1.1 403")
                || response.starts_with(b"HTTP/1.1 502")
            {
                break;
            }
        }
    })
    .await
    .unwrap();
    response
}

/// Keep a real TCP receiver active while a request is evaluated.  An entry in
/// `seen` means that the proxy opened the forbidden connection; the captured
/// bytes distinguish a connection with no application data from one that
/// received request headers or a body.
async fn live_receiver(
    listener: TcpListener,
    seen: Arc<Mutex<Option<Vec<u8>>>>,
    ready: Arc<Notify>,
) {
    ready.notify_one();
    let Ok((mut stream, _)) = listener.accept().await else {
        return;
    };
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 4096];
    if let Ok(Ok(size)) =
        tokio::time::timeout(Duration::from_millis(250), stream.read(&mut buffer)).await
    {
        bytes.extend_from_slice(&buffer[..size]);
    }
    *seen.lock().unwrap() = Some(bytes);
}

async fn response_head(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> Vec<u8> {
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let mut buffer = [0_u8; 4096];
            let size = stream.read(&mut buffer).await.unwrap();
            if size == 0 {
                break;
            }
            response.extend_from_slice(&buffer[..size]);
            if response.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
    })
    .await
    .unwrap();
    response
}

fn response_header(response: &[u8], name: &str) -> String {
    String::from_utf8_lossy(response)
        .lines()
        .find_map(|line| {
            let (field, value) = line.split_once(':')?;
            field
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
        .unwrap()
}

async fn credential_event(directory: &std::path::Path, request_id: &str) -> Value {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let text = match std::fs::read_to_string(directory.join("audit.jsonl")) {
                Ok(text) => text,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
                Err(error) => panic!("canonical audit read failed: {error}"),
            };
            if let Some(event) = text
                .lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                .find(|event| {
                    event["event"] == "security.credential_guard.evaluated"
                        && event["request_id"] == request_id
                })
            {
                return event;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("this request's canonical credential observation did not arrive")
}

fn single_credential_h1_request(port: u16, path: &str, credential: &str) -> Vec<u8> {
    format!(
        "GET http://127.0.0.1:{port}/{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {credential}\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

fn response_request_id(response: &hyper::Response<Incoming>) -> String {
    response
        .headers()
        .get("x-safeyolo-request-id")
        .expect("native response request identity missing")
        .to_str()
        .unwrap()
        .to_owned()
}

fn invalid_h1_request(port: u16, path: &str, byte: u8) -> Vec<u8> {
    let mut request = format!(
        "GET http://127.0.0.1:{port}/{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer key-"
    )
    .into_bytes();
    request.push(byte);
    request.extend_from_slice(b"\r\nConnection: keep-alive\r\n\r\n");
    request
}

fn h1_request_with_value(port: u16, path: &str, value: &[u8]) -> Vec<u8> {
    let mut request = format!(
        "GET http://127.0.0.1:{port}/{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: "
    )
    .into_bytes();
    request.extend_from_slice(value);
    request.extend_from_slice(b"\r\nConnection: keep-alive\r\n\r\n");
    request
}

fn hex_bytes(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|offset| u8::from_str_radix(&text[offset..offset + 2], 16).unwrap())
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn gzip_bytes(body: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(body).unwrap();
    encoder.finish().unwrap()
}

async fn run_h2_response_content_case(
    content_encoding: &'static str,
    response_body: Vec<u8>,
    expected_failure: Option<&'static str>,
) {
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("agent.sock");
    let policy_path = directory.path().join("policy.json");
    let data_dir = directory.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::write(data_dir.join("hmac_secret"), b"h2-response-key").unwrap();
    let (origin_listener, origin_address) = test_owned_endpoint::bind().await;
    let origin_host = origin_address.ip().to_string();
    let authority = origin_address.to_string();
    std::fs::write(
        &policy_path,
        json!({
            "permissions": [
                {"action":"network:request", "resource":"*", "effect":"allow"},
                {"action":"credential:use", "resource":format!("{origin_host}/*"), "effect":"allow"}
            ],
            "credential_rules": [{
                "name":"h2-response-credential",
                "patterns":["key-h2-response"],
                "allowed_hosts":[origin_host.clone()],
                "header_names":["authorization"]
            }],
            "scan_patterns": [{
                "name":"h2-response-body",
                "pattern":"h2-response-secret",
                "scope":["body"],
                "target":"response",
                "action":"block"
            }],
            "addons":{"credential_guard":{"enabled":true,"settings":{"use_default_credential_rules":false}}}
        })
        .to_string(),
    )
    .unwrap();

    let mut proxy_config = config(&directory, &policy_path, &socket, true);
    let tls = configure_h2_test_tls(&directory, &mut proxy_config, &origin_host);
    let origin_tls = h2_origin_tls(&tls);
    let origin_seen = Arc::new(Mutex::new(Vec::<(String, Vec<u8>)>::new()));
    let origin_seen_task = origin_seen.clone();
    let origin_response_body = response_body.clone();
    let origin_task = tokio::spawn(async move {
        let Ok((socket, _)) = origin_listener.accept().await else {
            return;
        };
        let socket = tokio_rustls::TlsAcceptor::from(Arc::new(origin_tls))
            .accept(socket)
            .await
            .unwrap();
        assert_eq!(socket.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        let service = service_fn(move |request: Request<Incoming>| {
            origin_seen_task.lock().unwrap().push((
                request.uri().path().to_owned(),
                request
                    .headers()
                    .get("authorization")
                    .map_or_else(Vec::new, |value| value.as_bytes().to_vec()),
            ));
            let body = origin_response_body.clone();
            async move {
                Ok::<_, Infallible>(
                    hyper::Response::builder()
                        .status(200)
                        .header("content-type", "text/plain")
                        .header("content-encoding", content_encoding)
                        .body(Full::new(Bytes::from(body)))
                        .unwrap(),
                )
            }
        });
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(socket), service)
            .await;
    });

    proxy_config.inspection = Some(Inspection {
        policy_file: policy_path.clone(),
        block_request: true,
        block_response: true,
        block_websocket_request: false,
        block_websocket_response: false,
    });
    let proxy = start_proxy(proxy_config).await.unwrap();
    let tls_stream =
        connect_h2_through_proxy(&socket, &authority, &origin_host, tls.proxy_ca).await;
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
            .await
            .unwrap();
    let connection_task = tokio::spawn(connection);
    let response = sender
        .send_request(
            Request::builder()
                .uri(format!("https://{authority}/h2-response"))
                .header("authorization", "Bearer key-h2-response")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 502);
    let request_id = response_request_id(&response);
    let response_bytes = response.collect().await.unwrap().to_bytes();
    assert!(
        !response_bytes
            .windows(b"h2-response-secret".len())
            .any(|window| window == b"h2-response-secret")
    );
    assert!(
        !response_bytes
            .windows(response_body.len())
            .any(|window| window == response_body.as_slice())
    );
    // The reusable origin session belongs to the intercepted client transport.
    // A locally blocked response must not abort that session's other streams.
    drop(sender);
    tokio::time::timeout(Duration::from_secs(2), connection_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), origin_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        origin_seen.lock().unwrap().as_slice(),
        &[(
            "/h2-response".to_owned(),
            b"Bearer key-h2-response".to_vec()
        )]
    );

    proxy.shutdown().await;
    let events = std::fs::read_to_string(directory.path().join("audit.jsonl")).unwrap();
    let rows = events
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .collect::<Vec<_>>();
    let credential = rows
        .iter()
        .position(|event| {
            event["event"] == "security.credential_guard.evaluated"
                && event["request_id"] == request_id
        })
        .expect("H2 response credential guard event missing");
    let scanner = rows
        .iter()
        .position(|event| {
            event["event"] == "security.pattern_scanner"
                && event["request_id"] == request_id
                && event["details"]["direction"] == "response"
        })
        .expect("H2 response scanner event missing");
    assert!(
        credential < scanner,
        "response scan ran before credential guard"
    );
    assert_eq!(rows[credential]["details"]["outcome"], "allowed");
    assert_eq!(rows[scanner]["decision"], "deny");
    assert!(!events.contains("key-h2-response"));
    assert!(!events.contains("h2-response-secret"));
    let audit = std::fs::read_to_string(directory.path().join("audit.jsonl")).unwrap();
    assert!(!audit.contains("key-h2-response"));
    assert!(!audit.contains("h2-response-secret"));
    if let Some(failure) = expected_failure {
        assert_eq!(rows[scanner]["details"]["failure"], failure);
        assert_eq!(rows[scanner]["details"]["error_type"], "ContentDecode");
    } else {
        assert!(rows[scanner]["details"]["failure"].is_null());
    }
    eprintln!(
        "h2 response observer: status=502 origin_alpn=h2 origin_path=/h2-response origin_authorization=Bearer key-h2-response credential_before_response_scanner=true response_encoding={content_encoding} scanner_failure={} scanner_error_type={} response_body_hex={} raw_canary_retained=false",
        expected_failure.unwrap_or("none"),
        expected_failure.map_or("none", |_| "ContentDecode"),
        hex_encode(&response_body)
    );
}
