//! Correlation for a single local room send. No message content, retry or
//! request authority. A local write does not prove receipt by the proxy.
use super::{BoxStream, Error};
use std::io;
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};
use std::task::{Context, Poll};
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(super) struct Attempt {
    pub id: String,
    start: Instant,
    progress: Arc<AtomicU8>,
}

impl Attempt {
    pub fn local(method: &hyper::Method, path: &str) -> Option<Self> {
        let room = path
            .strip_prefix("/api/coord/rooms/")?
            .strip_suffix("/send")?;
        if method != hyper::Method::POST || room.is_empty() || room.contains(['/', '?', '#']) {
            return None;
        }
        Some(Self {
            id: uuid::Uuid::new_v4().simple().to_string(),
            start: Instant::now(),
            progress: Arc::default(),
        })
    }

    pub fn connected(&self, stream: BoxStream) -> BoxStream {
        self.progress.store(1, Ordering::Relaxed);
        Box::new(Observed {
            stream,
            progress: self.progress.clone(),
        })
    }

    pub fn failure(&self, error: Error) -> Error {
        let stage = match self.progress.load(Ordering::Relaxed) {
            0 => "connect",
            1 => "connected",
            2 => "write",
            _ => "flushed",
        };
        Box::new(Failure {
            attempt_id: self.id.clone(),
            stage,
            elapsed_ms: self.start.elapsed().as_millis() as u64,
            timed_out: error.is::<tokio::time::error::Elapsed>(),
            reason: error.downcast_ref::<io::Error>().map(|e| e.kind()),
            source: error,
        })
    }
}

#[derive(Debug)]
pub(super) struct Failure {
    pub attempt_id: String,
    pub stage: &'static str,
    pub elapsed_ms: u64,
    pub timed_out: bool,
    reason: Option<io::ErrorKind>,
    source: Error,
}
impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.source.as_ref())
    }
}
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let result = if self.timed_out {
            "timed out"
        } else {
            "failed"
        };
        write!(
            f,
            "Room send {result} before response headers after {} ms ({})",
            self.elapsed_ms, self.stage
        )?;
        if let Some(reason) = self.reason {
            write!(f, " ({reason})")?;
        }
        write!(
            f,
            ". Check /explain?attempt_id={}. Do not resend automatically.",
            self.attempt_id
        )
    }
}

struct Observed {
    stream: BoxStream,
    progress: Arc<AtomicU8>,
}
impl AsyncRead for Observed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}
impl AsyncWrite for Observed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            self.progress.store(2, Ordering::Relaxed);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_flush(cx);
        if matches!(result, Poll::Ready(Ok(()))) && self.progress.load(Ordering::Relaxed) == 2 {
            self.progress.store(3, Ordering::Relaxed);
        }
        result
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::Method;
    use serde_json::json;
    use tokio::{io::AsyncReadExt, net::UnixListener, time::Duration};

    const SEND: &str = "/api/coord/rooms/fixture/send";

    #[test]
    fn only_local_room_posts_have_attempts() {
        assert!(Attempt::local(&Method::GET, SEND).is_none());
        for path in [
            "/other/send",
            "/api/coord/rooms/a/b/send",
            "/api/coord/rooms/a/send?home=other",
        ] {
            assert!(Attempt::local(&Method::POST, path).is_none());
        }
        let create = || Attempt::local(&Method::POST, SEND).unwrap().id;
        assert_ne!(create(), create());
    }

    #[tokio::test]
    async fn sender_exposes_exact_attempt_on_missing_headers_and_connect_failure() {
        let directory = tempfile::tempdir().unwrap();
        let token = directory.path().join("token");
        std::fs::write(&token, "synthetic-bearer").unwrap();
        let path = directory.path().join("socket");
        let run = || {
            super::super::helper_timeout(
                Some(&path),
                &token,
                SEND,
                Method::POST,
                json!({"body":"private-synthetic"}),
                Duration::from_secs(2),
            )
        };
        let failed = super::super::tool_failure(&run().await.unwrap_err());
        assert_eq!(failed["sender_stage"], "connect");
        assert!(failed["request_id"].is_null());
        let listener = UnixListener::bind(&path).unwrap();
        let server = async {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut raw = vec![0; 4096];
            let mut n = 0;
            while !raw[..n].ends_with(b"}") {
                let read = client.read(&mut raw[n..]).await.unwrap();
                assert_ne!(read, 0);
                n += read;
            }
            let wire = std::str::from_utf8(&raw[..n]).unwrap();
            let id = wire
                .lines()
                .find_map(|line| line.strip_prefix("x-safeyolo-attempt-id: "))
                .unwrap()
                .to_owned();
            assert!(safeyolo_audit_log::diagnostic::valid_attempt_id(&id));
            id
        };
        let (response, id) = tokio::join!(run(), server);
        let failure = super::super::tool_failure(&response.unwrap_err());
        assert_eq!(failure["attempt_id"], id);
        assert_ne!(failed["attempt_id"], id);
        assert_eq!(failure["sender_stage"], "flushed");
        assert_eq!(failure["response_received"], false);
        assert!(failure["request_id"].is_null());
        assert!(
            failure["diagnostic_reference"]
                .as_str()
                .unwrap()
                .ends_with(&id)
        );
        for secret in ["private-synthetic", "synthetic-bearer"] {
            assert!(!failure.to_string().contains(secret));
        }
    }
}
