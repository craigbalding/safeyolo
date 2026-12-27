use super::*;
mod native_tls;

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}
fn blocks(bytes: &[u8]) -> Vec<(u32, &[u8])> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let length = word(bytes, at + 4) as usize;
        assert!(length >= 12 && length.is_multiple_of(4));
        assert_eq!(word(bytes, at + length - 4) as usize, length);
        out.push((word(bytes, at), &bytes[at + 8..at + length - 4]));
        at += length;
    }
    assert_eq!(at, bytes.len());
    out
}
fn custom(body: &[u8]) -> (serde_json::Value, &[u8]) {
    assert_eq!(word(body, 0), ENTERPRISE.number);
    assert_eq!(&body[4..8], b"SYOB");
    let metadata = word(body, 8) as usize;
    let payload = word(body, 12) as usize;
    (
        serde_json::from_slice(&body[16..16 + metadata]).unwrap(),
        &body[16 + metadata..16 + metadata + payload],
    )
}
#[tokio::test]
async fn token_file_whitespace_cannot_grant_secrets_to_the_capture_reader() {
    use crate::packet_capture::{Profile, SecretOutput, Settings};
    use tokio::{io::AsyncWriteExt, net::TcpStream, time::timeout};
    const WAIT: std::time::Duration = std::time::Duration::from_secs(5);
    for (read_token, secret_token, secret_bearer) in [
        ("capture-reader", "capture-reader", None),
        ("capture-reader\n", "capture-reader", None),
        ("capture-reader ", "capture-reader", None),
        ("\u{1c}\u{a0}capture-reader\r\n", "capture-reader", None),
        ("capture-reader", " capture-reader\t", None),
        ("capture-reader", " \r\n\t", None),
        ("capture-reader", "secret-\u{e9}", None),
        ("capture-reader", "capture-secret", Some("capture-secret")),
        (
            "\t capture-reader\r\n",
            "\u{1c}\u{a0}capture-secret\r\n",
            Some("capture-secret"),
        ),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let mut config = crate::packet_capture::tests::config(directory.path());
        let read_path = directory.path().join("read-token");
        let secret_path = directory.path().join("secret-token");
        std::fs::write(&read_path, read_token).unwrap();
        std::fs::write(&secret_path, secret_token).unwrap();
        config.admin_port = Some(0);
        config.admin_api_token_file = Some(read_path);
        config.native_settings.as_mut().unwrap().packet_capture = Settings {
            profile: Profile::Pcapng,
            wss: true,
            tls_secrets: true,
            secrets_token_file: Some(secret_path),
            // Retain separately authorized secret output even if the WSS grant
            // is refused, so its reader must still filter available DSB bytes.
            file: Some(directory.path().join("capture.pcapng")),
            secret_outputs: vec![SecretOutput::File],
            ..Default::default()
        };
        let proxy = crate::Proxy::start(config).await.unwrap();
        let runtime = proxy.runtime.read().unwrap().clone();
        let capture = runtime
            .connection_events
            .as_ref()
            .unwrap()
            .observations
            .capture
            .get()
            .unwrap();
        let mut authorization = hyper::HeaderMap::new();
        authorization.insert(
            hyper::header::AUTHORIZATION,
            "Bearer capture-secret".parse().unwrap(),
        );
        assert_eq!(
            capture
                .authorize_secrets(&authorization, crate::admin_api::authenticate)
                .unwrap(),
            secret_bearer.is_some()
        );
        let secrets = capture
            .register_secrets("conn-local")
            .expect("separate secret output remains enabled");
        use rustls::KeyLog;
        secrets.log("CLIENT_RANDOM", &[1; 32], &[2; 48]);
        for (bearer, authorized) in std::iter::once(("capture-reader", false))
            .chain(secret_bearer.map(|bearer| (bearer, true)))
        {
            let mut stream = TcpStream::connect(runtime.admin_address.unwrap())
                .await
                .unwrap();
            stream.write_all(format!("GET /admin/capture HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nAuthorization: Bearer {bearer}\r\n\r\n").as_bytes()).await.unwrap();
            assert!(
                crate::connection_events::tests::head(&mut stream)
                    .await
                    .starts_with(b"HTTP/1.1 101")
            );
            let mut reader = crate::websocket::Reader::new(stream, false, None);
            let initial = timeout(WAIT, reader.read()).await.unwrap().unwrap();
            assert!(matches!(initial, crate::websocket::Event::Message(_)));
            let mut record = crate::observations::tests::sample(
                &runtime.connection_events.as_ref().unwrap().observations,
            );
            record.packet = Some(crate::packet_capture::Packet {
                link_type: 1,
                original_length: 1,
                precision_ns: 1,
            });
            record.point = crate::observations::Point::HostPacket;
            record.layer = crate::observations::Layer::WirePacket;
            runtime
                .connection_events
                .as_ref()
                .unwrap()
                .observations
                .emit(record);
            let crate::websocket::Event::Message(message) =
                timeout(WAIT, reader.read()).await.unwrap().unwrap()
            else {
                panic!("binary capture delivery required");
            };
            message
                .content()
                .with_bytes(|bytes| {
                    assert_eq!(blocks(bytes).iter().any(|b| b.0 == 10), authorized);
                    assert_eq!(bytes.windows(13).any(|b| b == b"CLIENT_RANDOM"), authorized);
                })
                .unwrap();
        }
        proxy.shutdown().await;
    }
}
