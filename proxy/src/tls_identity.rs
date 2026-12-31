//! Runtime stream observer for connection-scoped TLS observations.
//! Pure TLS parsing and fingerprinting live in `safeyolo-tls-identity`.

use std::{
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{connection_events::Connection, tunnels::BoxStream};

pub use server::observe_server;

#[cfg(any(target_os = "linux", test))]
pub(crate) use safeyolo_tls_identity::certificate;
#[cfg(test)]
use safeyolo_tls_identity::{
    ALPN_LIMIT, LIST_LIMIT, NAME_LIMIT, alpn_code, client_hello, sha256, short_hash,
};
pub(crate) use safeyolo_tls_identity::{
    Certificate, ClientCapture as Capture, ClientHello, ServerHelloObservation, TlsSession,
    observed_session,
};

struct ObservedClient {
    stream: BoxStream,
    connection: Connection,
    upstream: Option<Connection>,
    capture: Option<Capture>,
}

pub fn observe_client(
    stream: BoxStream,
    connection: Option<Connection>,
    upstream: Option<Connection>,
) -> BoxStream {
    match connection {
        Some(connection) => Box::new(ObservedClient {
            stream,
            connection,
            upstream,
            capture: Some(Capture::default()),
        }),
        None => stream,
    }
}
impl AsyncRead for ObservedClient {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let start = buffer.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buffer);
        if let Some(capture) = &mut self.capture {
            capture.feed(&buffer.filled()[start..]);
            if capture.done {
                let hello = capture.parsed();
                let upstream = self.upstream.take();
                if let Some(hello) = hello {
                    self.connection.client_hello(hello);
                    if let Some(upstream) = upstream {
                        upstream.observe_client_destination();
                    }
                }
                self.capture = None;
            }
        }
        result
    }
}
impl AsyncWrite for ObservedClient {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

mod server {
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use crate::{connection_events::Connection, tunnels::BoxStream};
    #[cfg(test)]
    use safeyolo_tls_identity::alpn_display;
    #[cfg(test)]
    use safeyolo_tls_identity::server::{HELLO_LIMIT, RETRY_RANDOM, parse};
    use safeyolo_tls_identity::server::{ServerCapture as Capture, Status};

    struct ObservedServer {
        stream: BoxStream,
        connection: Connection,
        capture: Option<Capture>,
    }

    pub fn observe_server(stream: BoxStream, connection: Option<Connection>) -> BoxStream {
        match connection {
            Some(connection) => Box::new(ObservedServer {
                stream,
                connection,
                capture: Some(Capture::default()),
            }),
            None => stream,
        }
    }

    impl ObservedServer {
        fn finish(&mut self) {
            if let Some(capture) = self.capture.take() {
                self.connection.server_hello(capture.observation);
            }
        }
    }

    impl Drop for ObservedServer {
        fn drop(&mut self) {
            self.finish();
        }
    }

    impl AsyncRead for ObservedServer {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let start = buffer.filled().len();
            let can_read = buffer.remaining() > 0;
            let result = Pin::new(&mut self.stream).poll_read(cx, buffer);
            if let Some(capture) = &mut self.capture {
                capture.feed(&buffer.filled()[start..]);
                if capture.observation.status != Status::Incomplete
                    || matches!(result, Poll::Ready(Err(_)))
                    || can_read && result.is_ready() && buffer.filled().len() == start
                {
                    self.finish();
                }
            }
            result
        }
    }

    impl AsyncWrite for ObservedServer {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.stream).poll_write(cx, bytes)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.stream).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.stream).poll_shutdown(cx)
        }
    }

    #[cfg(test)]
    pub(super) mod tests;
}

#[cfg(test)]
mod tests;
