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
        .start(proxy.runtime.clone());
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
    assert!(devices::registration(&data, session).unwrap().is_none());
    tokio::time::timeout(Duration::from_secs(5), events.read_to_end(&mut Vec::new()))
        .await
        .unwrap()
        .unwrap();
    listener.stop().await.unwrap();
    proxy.shutdown().await;
}

#[tokio::test]
async fn operator_task_browser_session_is_scoped_to_the_paired_listener() {
    async fn exchange(port: u16, path: &str, origin: &str, cookie: &str, body: Value) -> String {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        let body = body.to_string();
        let wire = format!(
            "POST {path} HTTP/1.1\r\nHost: fixture.invalid\r\nConnection: close\r\nOrigin: {origin}\r\nCookie: {cookie}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(wire.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        String::from_utf8(response).unwrap()
    }

    let directory = tempfile::tempdir().unwrap();
    let mut config = super::stats_tests::config(directory.path());
    let proxy = Proxy::start(config.clone()).await.unwrap();
    let data = config.data_dir();
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(
        data.join("instance_id"),
        "sy-11111111111111111111111111111111",
    )
    .unwrap();
    let reservation = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = reservation.local_addr().unwrap().port();
    drop(reservation);
    let mut settings = crate::native_config::Settings::default();
    settings.command_centre.enabled = true;
    settings.command_centre.share = "tailnet".into();
    settings.command_centre.events_port = port;
    std::fs::write(
        data.join("command-centre-tailnet-status.json"),
        json!({
            "state":"healthy", "admin_url":"https://fixture.invalid:9443/",
            "events_url":"wss://fixture.invalid:9444/admin/events",
            "admin_port":settings.command_centre.tailnet_admin_port,
            "events_port":settings.command_centre.tailnet_events_port,
        })
        .to_string(),
    )
    .unwrap();
    config.native_settings = Some(settings);
    config.native_config_dir = Some(directory.path().to_owned());
    Arc::make_mut(&mut proxy.runtime.write().unwrap())
        .config
        .native_config_dir = config.native_config_dir.clone();
    std::fs::write(
        directory.path().join("config.toml"),
        format!("data_dir={data:?}\n"),
    )
    .unwrap();
    crate::coord_rooms::bootstrap(directory.path()).unwrap();
    let conn = crate::coord_rooms::open(directory.path()).unwrap();
    conn.execute("INSERT INTO rooms VALUES ('rm-browser','owned',0)", [])
        .unwrap();
    conn.execute(
        "INSERT INTO memberships(room_id,principal_kind,principal_id,permissions,granted_at)
         VALUES ('rm-browser','agent','alice','send,receive',1)",
        [],
    )
    .unwrap();
    drop(conn);

    let listener = Prepared::bind(&config)
        .await
        .unwrap()
        .unwrap()
        .start(proxy.runtime.clone());

    let origin = "https://fixture.invalid:9444";
    let origin_wrong = "https://different.invalid";
    let pair_path = "/coord-chat/api/pair";
    let rooms = "/coord-chat/api/rooms";
    let invite = devices::browser::invite(&data).unwrap();
    let body = json!({"invite":invite.as_str()});
    assert!(
        exchange(port, pair_path, origin_wrong, "", body.clone())
            .await
            .starts_with("HTTP/1.1 403")
    );
    let paired = exchange(port, pair_path, origin, "", body.clone()).await;
    assert!(paired.starts_with("HTTP/1.1 200"));
    let header = paired
        .lines()
        .find(|line| line.starts_with("set-cookie: "))
        .unwrap();
    for attribute in ["; Secure", "; HttpOnly", "; SameSite=Strict"] {
        assert!(header.contains(attribute));
    }
    let cookie = header
        .strip_prefix("set-cookie: ")
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    assert!(
        exchange(port, pair_path, origin, "", body)
            .await
            .starts_with("HTTP/1.1 401")
    );
    let restored = exchange(port, rooms, origin, cookie, json!({})).await;
    assert!(restored.starts_with("HTTP/1.1 200"));
    assert!(
        restored
            .lines()
            .any(|line| line.starts_with("set-cookie: ") && line.contains(cookie))
    );
    assert!(
        exchange(port, rooms, origin_wrong, cookie, json!({}))
            .await
            .starts_with("HTTP/1.1 403")
    );
    assert!(
        exchange(port, "/admin/instance", origin, cookie, json!({}))
            .await
            .starts_with("HTTP/1.1 401")
    );
    let create = json!({
        "room":"owned", "operation_id":uuid::Uuid::new_v4().to_string(),
        "intent":{"action":"create","member":{"id":"alice","name":"Alice"},
            "title":"Check browser result","details":"Retain the room result."}
    });
    let changes = "/coord-chat/api/change";
    let recorded = exchange(port, changes, origin, cookie, create.clone()).await;
    assert!(recorded.starts_with("HTTP/1.1 200"), "{recorded}");
    let payload = |response: &str| {
        serde_json::from_str::<Value>(response.split_once("\r\n\r\n").unwrap().1).unwrap()
    };
    let receipt = payload(&recorded);
    let replay = exchange(port, changes, origin, cookie, create).await;
    assert_eq!(payload(&replay), receipt);
    let review = exchange(
        port,
        "/coord-chat/api/work",
        origin,
        cookie,
        json!({
            "room":"owned","work_id":receipt["work_id"],"version":receipt["version"],
        }),
    )
    .await;
    assert!(review.starts_with("HTTP/1.1 200"), "{review}");
    assert_eq!(payload(&review)["assignee"]["id"], "alice");
    let browse = exchange(
        port,
        "/coord-chat/api/work-list",
        origin,
        cookie,
        json!({"room":"owned"}),
    )
    .await;
    assert!(browse.starts_with("HTTP/1.1 200"), "{browse}");
    assert_eq!(payload(&browse)["work"][0]["work_id"], receipt["work_id"]);
    let sessions = devices::browser::list(&data).unwrap();
    assert!(
        devices::browser::revoke(&data, sessions["sessions"][0]["id"].as_str().unwrap()).unwrap()
    );
    assert!(
        exchange(port, rooms, origin, cookie, json!({}))
            .await
            .starts_with("HTTP/1.1 401")
    );
    listener.stop().await.unwrap();
    proxy.shutdown().await;
}
