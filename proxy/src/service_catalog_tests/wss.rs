use super::*;

async fn read_head(stream: &mut (impl AsyncReadExt + Unpin)) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        assert!(bytes.len() < 8192);
        bytes.push(stream.read_u8().await.unwrap());
    }
    String::from_utf8(bytes).unwrap()
}

#[tokio::test]
async fn credential_free_wss_upgrades_through_agent_socket() {
    timeout(Duration::from_secs(15), wss_workflow())
        .await
        .unwrap();
}

async fn wss_workflow() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let mut settings = config(root);
    settings.target_ip_mappings = serde_json::from_value(json!([
        {"host":"localhost", "ip":"127.0.0.1"}
    ]))
    .unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let ca = params.self_signed(&key).unwrap();
    let ca_file = root.join("proxy-ca.pem");
    std::fs::write(&ca_file, format!("{}{}", key.serialize_pem(), ca.pem())).unwrap();
    settings.tls_ca_file = Some(ca_file);

    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let origin_ca = root.join("origin.pem");
    std::fs::write(&origin_ca, cert.pem()).unwrap();
    settings.upstream_ca_file = Some(origin_ca);
    let origin_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        )
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = listener.local_addr().unwrap().port();
    let authority = format!("localhost:{origin_port}");
    let builtin = root.join("builtin");
    let user = root.join("services");
    std::fs::create_dir(&builtin).unwrap();
    std::fs::create_dir(&user).unwrap();
    settings.gateway_builtin_services_dir = Some(builtin.clone());
    settings.gateway_services_dir = Some(user);
    settings.policy_file = Some(root.join("policy.toml"));
    write_json(
        &builtin.join("example.yaml"),
        &json!({
            "schema_version": 1, "name": "example", "auth": {"type":"bearer"},
            "endpoints": {
                "api": {"origin":"https://localhost","credential":"inject"},
                "stream": {"origin":format!("wss://{authority}"),"credential":"none"}
            },
            "capabilities": {"reader":{"routes":[
                {"endpoint":"api","methods":["GET"],"path":"/read"},
                {"endpoint":"stream","methods":["GET"],"path":"/stream"}
            ]}}
        }),
    );
    std::fs::write(
        settings.policy_file.as_ref().unwrap(),
        format!(
            r#"
[hosts]
"{authority}" = {{egress = "allow"}}
"127.0.0.1:{origin_port}" = {{egress = "allow"}}
[service_endpoints]
"https://localhost" = "example"
"wss://{authority}" = "example"
[agents.alice.services.example]
capability = "reader"
token = "unused-test-credential"
"#
        ),
    )
    .unwrap();

    let origin = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut tls = tokio_rustls::TlsAcceptor::from(Arc::new(origin_tls))
            .accept(socket)
            .await
            .unwrap();
        let request = read_head(&mut tls).await;
        assert!(request.starts_with("GET /stream HTTP/1.1\r\n"), "{request}");
        assert!(!request.to_ascii_lowercase().contains("\r\nauthorization:"));
        tls.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n\x81\x02ok").await.unwrap();
        let mut reply = [0; 8];
        tls.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[..2], [0x81, 0x82]);
        assert_eq!([reply[6] ^ reply[2], reply[7] ^ reply[3]], *b"hi");
    });
    let socket_path = settings.listeners[0].socket_path.clone();
    let proxy = Proxy::start(settings).await.unwrap();
    let mut socket = UnixStream::connect(socket_path).await.unwrap();
    socket
        .write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let connected = read_head(&mut socket).await;
    assert!(connected.starts_with("HTTP/1.1 200"), "{connected}");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let tls_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut client = tokio_rustls::TlsConnector::from(Arc::new(tls_config))
        .connect("localhost".try_into().unwrap(), socket)
        .await
        .unwrap();
    client.write_all(format!("GET /stream HTTP/1.1\r\nHost: {authority}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").as_bytes()).await.unwrap();
    let switched = read_head(&mut client).await;
    if !switched.starts_with("HTTP/1.1 101") {
        let length = switched
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().unwrap())
            })
            .unwrap_or(0);
        let mut body = vec![0; length.min(1024)];
        client.read_exact(&mut body).await.unwrap();
        panic!("{switched}{}", String::from_utf8_lossy(&body));
    }
    let mut frame = [0; 4];
    client.read_exact(&mut frame).await.unwrap();
    assert_eq!(frame, *b"\x81\x02ok");
    client
        .write_all(&[0x81, 0x82, 1, 2, 3, 4, b'h' ^ 1, b'i' ^ 2])
        .await
        .unwrap();
    origin.await.unwrap();
    drop(client);
    proxy.shutdown().await;
    let audit = std::fs::read_to_string(root.join("audit.jsonl")).unwrap();
    assert!(
        audit.lines().any(|line| {
            let event: Value = serde_json::from_str(line).unwrap();
            event["event"] == "gateway.evaluated"
                && event["details"]["metadata"]["gateway_service"] == "example"
                && event["details"]["metadata"]["gateway_injected_header"].is_null()
                && event["details"]["trace"]["outcome"] == "authorized"
        }),
        "expected gateway authorization without credential injection"
    );
}
