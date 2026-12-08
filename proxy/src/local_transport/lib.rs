//! Host-local byte transport. Unix sockets and protected Windows named pipes
//! carry the same application bytes; neither transport supplies VM authority.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;
#[cfg(unix)]
pub use unix::*;
#[cfg(windows)]
pub use windows::*;

pub trait DisconnectSource {
    fn disconnect_probe(&self) -> std::io::Result<DisconnectProbe>;
}

pub fn disconnect_probe(source: &impl DisconnectSource) -> std::io::Result<DisconnectProbe> {
    source.disconnect_probe()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io, time::Duration};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn concurrent_connections_and_listener_ownership() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("listener");
        let (listener, owner) = bind_owned(&path).unwrap();
        assert!(bind_owned(&path).is_err());
        // The Unix live-listener probe makes one empty connection.
        #[cfg(unix)]
        drop(listener.accept().await.unwrap());
        let mut clients = Vec::new();
        for value in [11, 22] {
            let mut client = Stream::connect(&path).await.unwrap();
            client.write_u8(value).await.unwrap();
            let (mut server, _) = listener.accept().await.unwrap();
            assert_eq!(server.read_u8().await.unwrap(), value);
            server.write_u8(value + 1).await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), value + 1);
            clients.push((client, server));
        }
        drop((clients, listener, owner));
        // Windows closes pending overlapped operations through the I/O driver.
        // The last pipe instance can outlive its Rust owner until that driver
        // observes cancellation. Keep the active-listener refusal above, then
        // require the native name to become reusable after teardown completes.
        #[cfg(windows)]
        let _replacement = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match bind_owned(&path) {
                    Ok(replacement) => break replacement,
                    Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    Err(error) => panic!("retired listener could not be rebound: {error}"),
                }
            }
        })
        .await
        .expect("retired pipe listener still owns its native name");
        #[cfg(unix)]
        let _replacement = bind_owned(&path).unwrap();
    }

    #[tokio::test]
    async fn disconnect_probe_does_not_consume_request_bytes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("listener");
        let (listener, _owner) = bind_owned(&path).unwrap();
        let mut client = Stream::connect(&path).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let probe = disconnect_probe(&server).unwrap();
        client.write_all(b"request").await.unwrap();
        assert!(!probe.closed().unwrap());
        let mut bytes = [0; 7];
        server.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"request");
        drop(client);
        tokio::time::timeout(Duration::from_secs(2), async {
            while !probe.closed().unwrap() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            server.read(&mut bytes).await.unwrap_or_else(|e| {
                assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
                0
            }),
            0
        );
    }

    #[tokio::test]
    async fn disconnect_with_unread_data_preserves_bytes_and_cancels_waits() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("listener");
        let (listener, _owner) = bind_owned(&path).unwrap();
        let mut client = Stream::connect(&path).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let probe = disconnect_probe(&server).unwrap();
        client.write_all(b"buffered").await.unwrap();
        drop(client);
        tokio::time::timeout(Duration::from_secs(2), async {
            while !probe.closed().unwrap() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let mut bytes = [0; 8];
        server.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"buffered");
    }

    #[tokio::test]
    async fn tcp_disconnect_probe_preserves_buffered_bytes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let probe = disconnect_probe(&server).unwrap();
        client.write_all(b"request").await.unwrap();
        assert!(!probe.closed().unwrap());
        let mut bytes = [0; 7];
        server.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"request");
        drop(client);
        tokio::time::timeout(Duration::from_secs(2), async {
            while !probe.closed().unwrap() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn client_leaving_before_accept_does_not_retire_listener() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("listener");
        let (listener, _owner) = bind_owned(&path).unwrap();
        drop(Stream::connect(&path).await.unwrap());
        let client = tokio::spawn(async move {
            let mut client = Stream::connect(&path).await.unwrap();
            client.write_all(b"next").await.unwrap();
            // Hold the writer until its response to avoid discarding data on
            // close before the reader has consumed the native pipe buffer.
            assert_eq!(client.read_u8().await.unwrap(), 1);
        });
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut bytes = [0; 4];
                if stream.read_exact(&mut bytes).await.is_ok() {
                    assert_eq!(&bytes, b"next");
                    stream.write_u8(1).await.unwrap();
                    break;
                }
            }
            client.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn retired_listener_cannot_remove_a_replacement_path() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("listener");
        let (listener, owner) = bind_owned(&path).unwrap();
        std::fs::rename(&path, directory.path().join("old")).unwrap();
        std::fs::write(&path, b"replacement").unwrap();
        assert!(!owner.is_current().unwrap());
        drop((listener, owner));
        assert_eq!(std::fs::read(&path).unwrap(), b"replacement");
    }
}
