//! Paired sessions exercise the real restricted HTTP and event listeners.
use super::*;
use crate::{Proxy, command_centre::devices};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn request(port: u16, token: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
    let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    let body = body.to_string();
    let wire = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let (status, body) = super::stats_tests::exchange(stream, wire.as_bytes()).await;
    (status, serde_json::from_slice(&body).unwrap())
}

#[tokio::test]
async fn paired_listener_scopes_requests_and_closes_revoked_event_streams() {
    let directory = tempfile::tempdir().unwrap();
    let mut config = super::stats_tests::config(directory.path());
    let proxy = Proxy::start(config.clone()).await.unwrap();
    let data = config.data_dir();
    let instance = "sy-11111111111111111111111111111111";
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("instance_id"), instance).unwrap();

    let reservation = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = reservation.local_addr().unwrap().port();
    drop(reservation);
    let mut settings = crate::native_config::Settings::default();
    settings.command_centre.enabled = true;
    settings.command_centre.share = "tailnet".into();
    settings.command_centre.events_port = port;
    config.native_settings = Some(settings);
    config.native_config_dir = Some(directory.path().to_owned());
    // Publication is checked by command_centre_installed. This listener uses
    // the same runtime and native host settings without a Tailnet subprocess.
    let listener = Prepared::bind(&config)
        .await
        .unwrap()
        .unwrap()
        .start(proxy.runtime.clone(), crate::admin_api::route);
    assert_eq!(
        request(
            port,
            super::stats_tests::TOKEN,
            "GET",
            "/admin/instance",
            Value::Null
        )
        .await
        .0,
        401
    );

    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let sign = |message: &str| URL_SAFE_NO_PAD.encode(key.sign(&rng, message.as_bytes()).unwrap());
    let invite = devices::invite(&data).unwrap();
    let pair = json!({"instance_id":instance,"invite":invite.as_str(),
        "public_key":URL_SAFE_NO_PAD.encode(key.public_key().as_ref()),
        "signature":sign(&format!("safeyolo-commander-pair/v1\n{instance}\n{}", invite.as_str()))});
    let (status, paired) = request(port, "", "POST", "/admin/commander/pair", pair.clone()).await;
    assert_eq!(status, 200, "{paired}");
    assert_eq!(
        request(port, "", "POST", "/admin/commander/pair", pair)
            .await
            .0,
        401
    );
    let id = paired["device_id"].as_str().unwrap();
    let (status, challenge) = request(
        port,
        "",
        "POST",
        "/admin/commander/challenge",
        json!({"instance_id":instance,"device_id":id}),
    )
    .await;
    assert_eq!(status, 200);
    let challenge = challenge["challenge"].as_str().unwrap();
    let body = json!({"instance_id":instance,"device_id":id,"challenge":challenge,
        "signature":sign(&format!("safeyolo-commander-session/v1\n{instance}\n{id}\n{challenge}"))});
    let (status, session) =
        request(port, "", "POST", "/admin/commander/session", body.clone()).await;
    assert_eq!(status, 200);
    assert_eq!(
        request(port, "", "POST", "/admin/commander/session", body)
            .await
            .0,
        401
    );
    let session = session["session"].as_str().unwrap();
    assert_eq!(
        request(port, session, "GET", "/admin/instance", Value::Null)
            .await
            .0,
        200
    );
    assert_eq!(
        request(port, session, "GET", "/admin/previews", Value::Null)
            .await
            .0,
        200
    );
    for (method, path) in [
        ("GET", "/stats"),
        ("GET", "/admin/policy"),
        ("POST", "/admin/agents/alice/stop"),
        ("POST", "/admin/commander/pair?extra=1"),
    ] {
        assert_eq!(
            request(port, session, method, path, Value::Null).await.0,
            401,
            "{path}"
        );
    }
    assert_eq!(
        request(
            port,
            session,
            "POST",
            "/admin/previews",
            json!({"id":"declaration:other","revision":1,"add_seconds":60})
        )
        .await
        .0,
        400
    );

    std::fs::write(
        data.join("commander-firebase.json"),
        r#"{"project_id":"test","application_id":"app","api_key":"public","sender_id":"123"}"#,
    )
    .unwrap();
    let (status, registered) = request(
        port,
        session,
        "POST",
        "/admin/commander-push",
        json!({"operation":"pair","registration_token":"owned-device-registration-token"}),
    )
    .await;
    assert_eq!(status, 200, "{registered}");
    assert_eq!(
        request(port, session, "GET", "/admin/commander-push", Value::Null)
            .await
            .1["paired"],
        true
    );

    let mut events = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    events.write_all(format!("GET /admin/events HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nAuthorization: Bearer {session}\r\n\r\n").as_bytes()).await.unwrap();
    let mut headers = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !headers.ends_with(b"\r\n\r\n") {
            headers.push(events.read_u8().await.unwrap());
        }
    })
    .await
    .unwrap();
    assert!(headers.starts_with(b"HTTP/1.1 101"));
    assert!(devices::revoke(&data, id).unwrap());
    assert_eq!(
        request(port, session, "GET", "/admin/instance", Value::Null)
            .await
            .0,
        401
    );
    assert!(
        devices::registration_for_test(&data, session)
            .unwrap()
            .is_none()
    );
    tokio::time::timeout(Duration::from_secs(5), events.read_to_end(&mut Vec::new()))
        .await
        .unwrap()
        .unwrap();
    listener.stop().await.unwrap();
    proxy.shutdown().await;
}
