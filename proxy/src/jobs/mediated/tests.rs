use super::*;
use crate::jobs::{network, tests::spec};
use std::{path::Path, time::Duration};
use tokio::net::TcpListener;

fn limits() -> ServiceLimits {
    ServiceLimits {
        services: vec!["simple".into()],
        max_calls: 5,
        max_request_bytes: MESSAGE_BYTES,
        max_response_bytes: 100_000,
    }
}

async fn rpc(path: &Path, value: Value) -> Value {
    let mut stream = LocalStream::connect(path).await.unwrap();
    let bytes = serde_json::to_vec(&value).unwrap();
    stream.write_u32(bytes.len() as u32).await.unwrap();
    stream.write_all(&bytes).await.unwrap();
    let length = stream.read_u32().await.unwrap();
    assert!(length as usize <= MESSAGE_BYTES);
    let mut bytes = vec![0; length as usize];
    stream.read_exact(&mut bytes).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn selected_spec() -> crate::jobs::JobSpec {
    let mut job = spec();
    job.gate_id = "proof".into();
    job
}

#[tokio::test]
async fn complete_large_evidence_is_chunked_and_off_scope_calls_are_denied() {
    let root = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let origin = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = origin.local_addr().unwrap().port();
    let config = network::tests::config(root.path(), port);
    let proxy = crate::Proxy::start(crate::native_config::read(&config).unwrap())
        .await
        .unwrap();
    let bytes = serde_json::to_vec(&json!({"body":"a".repeat(80_000)})).unwrap();
    let expected = bytes.clone();
    let provider = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(stream.read_u8().await.unwrap());
        }
        let header = String::from_utf8(header).unwrap().to_ascii_lowercase();
        assert!(header.contains("authorization: bearer synthetic-job-provider-secret"));
        assert!(!header.contains("sgw_"));
        assert!(header.contains("anthropic-version: 2023-06-01"));
        stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"capture-1\"\r\nConnection: close\r\n\r\n", bytes.len()).as_bytes()).await.unwrap();
        stream.write_all(&bytes).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), origin.accept())
                .await
                .is_err()
        );
    });
    let mut client = network::Client::connect_mediated(
        &config,
        root.path(),
        &selected_spec(),
        &"1".repeat(32),
        &["parent-check".into()],
    )
    .await
    .unwrap();
    let captures = Captures::default();
    let socket = root.path().join("bridge.sock");
    let bridge = Bridge::new(
        LocalListener::bind(&socket).unwrap(),
        &client,
        limits(),
        captures.clone(),
    )
    .unwrap();
    let serving = tokio::spawn(bridge.serve());
    let call = |path: &str| json!({"kind":"service","service":"simple","method":"GET","url":format!("http://127.0.0.1:{port}{path}")});
    let mut versioned = call("/value");
    versioned["headers"] = json!({"anthropic-version":"2023-06-01"});
    let reply = rpc(&socket, versioned).await;
    assert_eq!(reply["ok"], true, "{reply}");
    let handle = reply["value"]["id"].as_str().unwrap();
    let mut captured = Vec::new();
    while captured.len() < expected.len() {
        let chunk = rpc(
            &socket,
            json!({"kind":"read","id":handle,"offset":captured.len(),"length":CHUNK_BYTES}),
        )
        .await;
        assert_eq!(chunk["ok"], true, "{chunk}");
        captured.extend(
            STANDARD
                .decode(chunk["value"]["data_base64"].as_str().unwrap())
                .unwrap(),
        );
    }
    assert_eq!(captured, expected);
    assert_eq!(reply["value"]["sha256"], digest(&captured));
    for value in [
        json!({"kind":"read","id":handle,"offset":0,"length":CHUNK_BYTES+1}),
        json!({"kind":"read","id":handle,"offset":expected.len()+1,"length":1}),
        json!({"kind":"service","service":"unselected","method":"GET","url":format!("http://127.0.0.1:{port}/value")}),
        json!({"kind":"service","service":"simple","method":"CONNECT","url":"https://api.github.com"}),
        call("/write"),
        json!({"kind":"service","service":"simple","method":"POST","url":format!("http://127.0.0.1:{port}/value")}),
        json!({"kind":"service","service":"simple","method":"GET","url":"http://denied.example/value"}),
        {
            let mut request = call("/value");
            request["headers"] = json!({"Authorization":"Bearer substituted"});
            request
        },
        {
            let mut request = call("/value");
            request["headers"] = json!({"X-SafeYolo-Agent-ID":"peer"});
            request
        },
        {
            let mut request = call("/value");
            request["headers"] = json!({"Host":"unadopted.invalid"});
            request
        },
    ] {
        assert_eq!(rpc(&socket, value).await["ok"], false);
    }
    client.confirm_current().await.unwrap();
    serving.abort();
    assert!(serving.await.unwrap_err().is_cancelled());
    client.close().await.unwrap();
    provider.await.unwrap();
    let records = captures.finish().unwrap();
    assert_eq!(
        records[0].request_headers["anthropic-version"],
        "2023-06-01"
    );
    assert_eq!(records[0].source_revision.as_deref(), Some("\"capture-1\""));
    assert_eq!(
        STANDARD
            .decode(records[0].retained_base64.as_ref().unwrap())
            .unwrap(),
        expected
    );
    assert_eq!(records[0].error, None);
    assert!(records.iter().skip(1).all(|record| record.error.is_some()));
    proxy.shutdown().await;
}

#[tokio::test]
async fn adopted_authentication_reaches_the_gateway_without_guest_override_or_token_evidence() {
    for (auth, header, expected) in [
        (
            "{type: api_key, header: x-api-key, allow_http: true}",
            "x-api-key",
            "x-api-key: synthetic-job-provider-secret".to_owned(),
        ),
        (
            "{type: api_key, header: X-Adopted-Key, allow_http: true}",
            "X-Adopted-Key",
            "x-adopted-key: synthetic-job-provider-secret".to_owned(),
        ),
        (
            "{type: bearer, allow_http: true}",
            "Authorization",
            "authorization: Bearer synthetic-job-provider-secret".to_owned(),
        ),
        (
            "{type: basic, username: model-check, allow_http: true}",
            "Authorization",
            format!(
                "authorization: Basic {}",
                STANDARD.encode("model-check:synthetic-job-provider-secret")
            ),
        ),
    ] {
        let root = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let origin = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = origin.local_addr().unwrap().port();
        let config = network::tests::config(root.path(), port);
        let definition = root.path().join("services/simple.yaml");
        let source = std::fs::read_to_string(&definition)
            .unwrap()
            .replace("{type: bearer, allow_http: true}", auth)
            .replace("methods: [GET]", "methods: [POST]")
            .replace("path: /value", "path: /v1/messages");
        std::fs::write(definition, source).unwrap();
        let proxy = crate::Proxy::start(crate::native_config::read(&config).unwrap())
            .await
            .unwrap();
        let provider = tokio::spawn(async move {
            let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), origin.accept())
                .await
                .unwrap()
                .unwrap();
            let mut bytes = Vec::new();
            while !bytes.ends_with(b"\r\n\r\n") {
                bytes.push(stream.read_u8().await.unwrap());
            }
            let headers = String::from_utf8(bytes).unwrap();
            assert!(headers.starts_with("POST /v1/messages HTTP/1.1\r\n"));
            let (name, expected_value) = expected.split_once(": ").unwrap();
            let received_value = headers
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.trim());
            assert_eq!(received_value, Some(expected_value));
            assert!(!headers.contains("sgw_"));
            let mut body = [0; 2];
            stream.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"{}");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await
                .unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(100), origin.accept())
                    .await
                    .is_err()
            );
        });
        let client = network::Client::connect_mediated(
            &config,
            root.path(),
            &selected_spec(),
            &"6".repeat(32),
            &[],
        )
        .await
        .unwrap();
        let captures = Captures::default();
        let socket = root.path().join("bridge.sock");
        let mut selected = limits();
        selected.max_calls = 1;
        let bridge = Bridge::new(
            LocalListener::bind(&socket).unwrap(),
            &client,
            selected,
            captures.clone(),
        )
        .unwrap();
        let serving = tokio::spawn(bridge.serve());
        let call = json!({"kind":"service","service":"simple","method":"POST","url":format!("http://127.0.0.1:{port}/v1/messages"),"body_base64":STANDARD.encode(b"{}")});
        for name in [
            header.to_ascii_uppercase(),
            "aUtHoRiZaTiOn".into(),
            "X-API-Key".into(),
            "X-SafeYolo-Agent".into(),
            "Host".into(),
            "Content-Length".into(),
        ] {
            let mut substituted = call.clone();
            substituted["headers"] = json!({name:"substituted"});
            let reply = rpc(&socket, substituted).await;
            assert_eq!(reply["ok"], false, "{auth}: {reply}");
            assert!(captures.finish().unwrap().is_empty());
        }
        let reply = rpc(&socket, call.clone()).await;
        assert_eq!(reply["ok"], true, "{auth}: {reply}");
        assert_eq!(rpc(&socket, call).await["ok"], false);
        serving.abort();
        assert!(serving.await.unwrap_err().is_cancelled());
        client.close().await.unwrap();
        provider.await.unwrap();
        let records = captures.finish().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].status, Some(200));
        assert_eq!(records[0].error, None);
        assert!(records[0].request_headers.is_empty());
        let evidence = serde_json::to_string(&records).unwrap();
        assert!(!evidence.contains("sgw_"));
        assert!(!evidence.contains("synthetic-job-provider-secret"));
        proxy.shutdown().await;
    }
}

#[tokio::test]
async fn policy_revocation_closes_a_held_response_and_discards_late_evidence() {
    held_response_cleanup(false).await;
}

#[tokio::test]
async fn shutdown_closes_a_held_response_and_discards_late_evidence() {
    held_response_cleanup(true).await;
}

async fn held_response_cleanup(shutdown: bool) {
    let root = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let origin = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = origin.local_addr().unwrap().port();
    let config = network::tests::config(root.path(), port);
    let mut proxy = Some(
        crate::Proxy::start(crate::native_config::read(&config).unwrap())
            .await
            .unwrap(),
    );
    let mut client = network::Client::connect_mediated(
        &config,
        root.path(),
        &selected_spec(),
        &"2".repeat(32),
        &[],
    )
    .await
    .unwrap();
    let captures = Captures::default();
    let socket = root.path().join("bridge.sock");
    let bridge = Bridge::new(
        LocalListener::bind(&socket).unwrap(),
        &client,
        limits(),
        captures.clone(),
    )
    .unwrap();
    let serving = tokio::spawn(bridge.serve());
    let pending = tokio::spawn(async move {
        rpc(&socket, json!({"kind":"service","service":"simple","method":"GET","url":format!("http://127.0.0.1:{port}/value")})).await
    });
    let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), origin.accept())
        .await
        .unwrap()
        .unwrap();
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        header.push(stream.read_u8().await.unwrap());
    }
    let shutdown_task = if shutdown {
        Some(tokio::spawn(proxy.take().unwrap().shutdown()))
    } else {
        let policy = root.path().join("policy.toml");
        let source = std::fs::read_to_string(&policy).unwrap();
        std::fs::write(&policy, source.replace("[agents.\"gate:proof\".services.simple]\ncapability = \"reader\"\ntoken = \"job-secret\"", "")).unwrap();
        assert!(
            proxy
                .as_mut()
                .unwrap()
                .reload_policy_if_changed()
                .await
                .unwrap()
        );
        None
    };
    // Listener teardown gives accepted transports a ten-second grace before
    // cancelling and joining them. Wait for that existing cleanup contract.
    let delegated_listener = client.service_access().unwrap().0;
    let revoked = tokio::time::timeout(Duration::from_secs(12), client.revoked()).await;
    assert!(
        revoked.is_ok(),
        "delegation cleanup exceeded twelve seconds: shutdown={shutdown}, shutdown_finished={:?}, request_finished={}, delegated_listener_exists={}",
        shutdown_task.as_ref().map(|task| task.is_finished()),
        pending.is_finished(),
        delegated_listener.exists(),
    );
    // The provider's delayed successful bytes cannot restore the old listener.
    let _ = stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        .await;
    let reply = tokio::time::timeout(Duration::from_secs(5), pending)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply["ok"], false, "{reply}");
    serving.abort();
    assert!(serving.await.unwrap_err().is_cancelled());
    client.close().await.unwrap();
    let records = captures.finish().unwrap();
    assert_eq!(records.len(), 1);
    assert!(records[0].request_started);
    assert!(records[0].error.is_some());
    assert!(records[0].response_sha256.is_none());
    if let Some(shutdown_task) = shutdown_task {
        tokio::time::timeout(Duration::from_secs(5), shutdown_task)
            .await
            .unwrap()
            .unwrap();
    } else {
        // The unchanged call under a fresh delegation has no saved grant now.
        let next = network::Client::connect_mediated(
            &config,
            root.path(),
            &selected_spec(),
            &"3".repeat(32),
            &[],
        )
        .await
        .unwrap();
        assert!(next.service_access().unwrap().1.is_empty());
        next.close().await.unwrap();
        proxy.unwrap().shutdown().await;
    }
}

#[test]
fn adopted_limits_are_finite_and_message_sizes_fit_both_abis() {
    let mut value = limits();
    assert!(value.validate().is_ok());
    value.max_request_bytes = MESSAGE_BYTES + 1;
    assert!(value.validate().is_err());
    value.max_request_bytes = MESSAGE_BYTES;
    value.max_calls = usize::MAX;
    assert!(value.validate().is_err());
    assert!(serde_json::to_vec(&json!({"ok":true,"value":{"data_base64":STANDARD.encode(vec![0;CHUNK_BYTES]),"total_bytes":usize::MAX}})).unwrap().len() < MESSAGE_BYTES);
}

#[tokio::test]
async fn oversized_provider_evidence_is_unavailable_and_never_truncated() {
    let root = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let origin = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = origin.local_addr().unwrap().port();
    let config = network::tests::config(root.path(), port);
    let proxy = crate::Proxy::start(crate::native_config::read(&config).unwrap())
        .await
        .unwrap();
    let provider = tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(stream.read_u8().await.unwrap());
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nabcde")
            .await
            .unwrap();
    });
    let client = network::Client::connect_mediated(
        &config,
        root.path(),
        &selected_spec(),
        &"4".repeat(32),
        &[],
    )
    .await
    .unwrap();
    let captures = Captures::default();
    let mut selected = limits();
    selected.max_calls = 1;
    selected.max_response_bytes = 4;
    let bridge = Bridge::new(
        LocalListener::bind(root.path().join("bridge.sock")).unwrap(),
        &client,
        selected,
        captures.clone(),
    )
    .unwrap();
    let url = format!("http://127.0.0.1:{port}/value");
    assert!(
        bridge
            .service(
                "simple".into(),
                "GET".into(),
                url.clone(),
                String::new(),
                BTreeMap::new()
            )
            .await
            .unwrap_err()
            .to_string()
            .contains("response limit")
    );
    assert!(
        bridge
            .service(
                "simple".into(),
                "GET".into(),
                url,
                String::new(),
                BTreeMap::new()
            )
            .await
            .unwrap_err()
            .to_string()
            .contains("call limit")
    );
    let records = captures.finish().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].status, Some(200));
    assert!(records[0].error.is_some());
    assert!(records[0].response_sha256.is_none());
    assert!(records[0].retained_base64.is_none());
    assert!(bridge.read(&records[0].id, 0, 1).is_err());
    client.close().await.unwrap();
    provider.await.unwrap();
    proxy.shutdown().await;
}

#[tokio::test]
async fn interrupted_effect_retains_uncertainty_separately_from_findings() {
    let root = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let origin = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = origin.local_addr().unwrap().port();
    let config = network::tests::config(root.path(), port);
    let service = root.path().join("services/simple.yaml");
    let definition = std::fs::read_to_string(&service)
        .unwrap()
        .replace("methods: [GET]", "methods: [GET, POST]");
    std::fs::write(service, definition).unwrap();
    let proxy = crate::Proxy::start(crate::native_config::read(&config).unwrap())
        .await
        .unwrap();
    let client = network::Client::connect_mediated(
        &config,
        root.path(),
        &selected_spec(),
        &"5".repeat(32),
        &[],
    )
    .await
    .unwrap();
    let captures = Captures::default();
    let bridge = Bridge::new(
        LocalListener::bind(root.path().join("bridge.sock")).unwrap(),
        &client,
        limits(),
        captures.clone(),
    )
    .unwrap();
    let mut pending = Box::pin(bridge.service(
        "simple".into(),
        "POST".into(),
        format!("http://127.0.0.1:{port}/value"),
        STANDARD.encode(b"{}"),
        BTreeMap::new(),
    ));
    let held = async {
        let (mut stream, _) = origin.accept().await.unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(stream.read_u8().await.unwrap());
        }
        stream
    };
    let mut provider = tokio::select! {
        stream = held => stream,
        result = &mut pending => panic!("effect completed before response: {result:?}"),
        _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("effect did not reach controlled provider"),
    };
    drop(pending);
    client.close().await.unwrap();
    let _ = provider
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        .await;
    let records = captures.finish().unwrap();
    assert_eq!(records[0].effect_outcome, "uncertain");
    assert!(records[0].request_started);
    assert_eq!(records[0].request_sha256, digest(b"{}"));
    assert_eq!(records[0].request_body_base64, STANDARD.encode(b"{}"));
    assert!(records[0].error.is_some());
    assert!(records[0].response_sha256.is_none());
    proxy.shutdown().await;
}
