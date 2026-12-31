use safeyolo_proxy::admin_listener::Prepared;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

pub(super) mod stats_tests {
    use std::time::Duration;
    use tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
        time::timeout,
    };

    pub(super) const TOKEN: &str = "owned-operator-stats-fixture";

    pub(super) async fn exchange(
        mut stream: impl AsyncRead + AsyncWrite + Unpin,
        request: &[u8],
    ) -> (u16, Vec<u8>) {
        timeout(Duration::from_secs(5), async {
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
}

#[path = "../admin_listener/work_watch_tests.rs"]
mod work_watch_tests;
