//! Only the in-process credential enforcer can report a refusal before egress.
//! Wire status, headers and empty provider listings do not establish non-delivery.
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::TokioIo;
use serde::Serialize;
use serde_json::Value;
use std::sync::OnceLock;
use tokio::io::{AsyncRead, AsyncWrite};

type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone, Debug, Serialize)]
pub struct LocalRefusal {
    pub request_id: String,
    pub status: u16,
    pub blocked_by: &'static str,
}

#[derive(Default)]
pub struct Transport {
    refusal: OnceLock<LocalRefusal>,
}

impl Transport {
    /// Called only on the owned request's credential-enforcement return path,
    /// before the proxy opens its original outbound connection.
    pub fn credential_refused(&self, request_id: &str, status: u16) {
        let _ = self.refusal.set(LocalRefusal {
            request_id: request_id.into(),
            status,
            blocked_by: "credential-guard",
        });
    }

    /// Join the private, single-request listener before relying on its proof.
    pub fn refusal_after_stop(&self, stopped: bool) -> Option<LocalRefusal> {
        stopped.then(|| self.refusal.get().cloned()).flatten()
    }
}

struct Connection(tokio::task::JoinHandle<std::result::Result<(), hyper::Error>>);
impl Drop for Connection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Send one host-generated request to its private proxy listener. Errors remain
/// uncertain unless that listener supplies separate in-process refusal proof.
pub async fn exchange<S>(stream: S, request: Request<Full<Bytes>>) -> Result<Value, Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut client, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    let _driver = Connection(tokio::spawn(connection));
    let response = client.send_request(request).await?;
    let status = response.status();
    let mut incoming = response.into_body();
    let mut bytes = Vec::new();
    while let Some(frame) = incoming.frame().await {
        if let Ok(data) = frame?.into_data() {
            if data.len() > (1024 * 1024usize).saturating_sub(bytes.len()) {
                return Err("GitHub publication response exceeded 1 MiB".into());
            }
            bytes.extend_from_slice(&data);
        }
    }
    if !status.is_success() {
        return Err(format!("GitHub publication dependency returned HTTP {status}").into());
    }
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn attempt(response: &[u8], refusal: bool) -> (Result<Value, Error>, Arc<Transport>) {
        let transport = Arc::new(Transport::default());
        let observation = transport.clone();
        let (client, mut server) = tokio::io::duplex(8192);
        let response = response.to_vec();
        let peer = tokio::spawn(async move {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(server.read_u8().await.unwrap());
            }
            if refusal {
                observation.credential_refused("req-owned", 428);
            }
            server.write_all(&response).await.unwrap();
        });
        let request = Request::post("https://api.github.com/repos/owner/repo/check-runs")
            .header("host", "api.github.com")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let result = exchange(client, request).await;
        peer.await.unwrap();
        (result, transport)
    }

    const REFUSED: &[u8] = b"HTTP/1.1 428 Precondition Required\r\nX-Blocked-By: credential-guard\r\nContent-Length: 2\r\n\r\n{}";

    #[tokio::test]
    async fn wire_refusal_cannot_claim_local_proof() {
        let (result, transport) = attempt(REFUSED, false).await;
        assert!(result.unwrap_err().to_string().contains("428"));
        assert!(transport.refusal_after_stop(true).is_none());
    }

    #[tokio::test]
    async fn owned_refusal_requires_listener_teardown() {
        let (result, transport) = attempt(REFUSED, true).await;
        assert!(result.is_err());
        assert!(transport.refusal_after_stop(false).is_none());
        let proof = transport.refusal_after_stop(true).unwrap();
        assert_eq!(proof.request_id, "req-owned");
        assert_eq!(proof.status, 428);
        assert_eq!(proof.blocked_by, "credential-guard");
    }

    #[tokio::test]
    async fn lost_reply_without_local_proof_stays_uncertain() {
        let (result, transport) = attempt(b"", false).await;
        assert!(result.is_err());
        assert!(transport.refusal_after_stop(true).is_none());
    }

    #[tokio::test]
    async fn lost_local_reply_preserves_proved_refusal() {
        let (result, transport) = attempt(b"", true).await;
        assert!(result.is_err());
        assert!(transport.refusal_after_stop(true).is_some());
    }

    #[tokio::test]
    async fn confirmed_response_is_independent_of_listener_teardown() {
        let (result, transport) = attempt(
            b"HTTP/1.1 201 Created\r\nContent-Length: 9\r\n\r\n{\"id\":42}",
            false,
        )
        .await;
        assert_eq!(result.unwrap()["id"], 42);
        assert!(transport.refusal_after_stop(false).is_none());
    }
}
