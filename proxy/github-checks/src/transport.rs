//! Only the owned proxy request can report a local interception and dispatch.
//! Wire status, headers and empty provider listings do not establish non-delivery.
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::TokioIo;
use serde::Serialize;
use serde_json::Value;
use std::sync::{
    OnceLock,
    atomic::{AtomicBool, Ordering},
};
use tokio::io::{AsyncRead, AsyncWrite};

type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone, Debug, Serialize)]
pub struct LocalRefusal {
    pub request_id: String,
    pub method: String,
    pub status: u16,
    pub blocked_by: String,
    pub approval_id: Option<String>,
    pub retry_after: Option<String>,
    pub before_egress: bool,
    pub reason: String,
}

impl LocalRefusal {
    pub fn recovery(&self) -> String {
        if !self.before_egress && !matches!(self.method.as_str(), "GET" | "HEAD") {
            return "reconcile the original publication invocation before any further write".into();
        }
        match self.status {
            428 if self.approval_id.is_some() => format!("inspect approval {} and effective access; after approval is effective, request pending re-evaluation of the same Work obligation", self.approval_id.as_deref().unwrap()),
            428 => "inspect the retained policy challenge and its next action through the existing approval or policy owner; after access is effective, request pending re-evaluation of the same Work obligation".into(),
            429 | 503 if self.retry_after.is_some() => format!("retry is held until Retry-After {}; then request pending re-evaluation of the same Work obligation", self.retry_after.as_deref().unwrap()),
            _ => "restore the denied access or failed setup shown by this request, then request pending re-evaluation of the same Work obligation".into(),
        }
    }
}

impl std::fmt::Display for LocalRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "local {} interception HTTP {} (request {}): {}; {}",
            self.blocked_by,
            self.status,
            self.request_id,
            self.reason,
            self.recovery()
        )
    }
}
impl std::error::Error for LocalRefusal {}

/// A response body is diagnostic data. Only the private listener can establish
/// that it came from local enforcement and is suitable for recovery feedback.
#[derive(Debug)]
pub struct ResponseError {
    status: u16,
    pub body: Value,
}
impl std::fmt::Display for ResponseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "GitHub publication dependency returned HTTP {}",
            self.status
        )?;
        if let Some(detail) = self
            .body
            .get("error")
            .or_else(|| self.body.get("message"))
            .and_then(Value::as_str)
        {
            write!(f, ": {}", detail.chars().take(1024).collect::<String>())?;
        }
        Ok(())
    }
}
impl std::error::Error for ResponseError {}

#[derive(Default)]
pub struct Transport {
    refusal: OnceLock<LocalRefusal>,
    dispatched: AtomicBool,
}

impl Transport {
    /// Called immediately before the original request is handed to its sender.
    pub fn dispatch(&self) {
        self.dispatched.store(true, Ordering::SeqCst);
    }

    /// The common response boundary supplies provenance, never wire headers.
    pub fn local_response(
        &self,
        request_id: &str,
        status: u16,
        blocked_by: &str,
        approval_id: Option<&str>,
        retry_after: Option<&str>,
        reason: &str,
    ) {
        let _ = self.refusal.set(LocalRefusal {
            request_id: request_id.into(),
            method: String::new(),
            status,
            blocked_by: blocked_by.into(),
            approval_id: approval_id.map(str::to_owned),
            retry_after: retry_after.map(str::to_owned),
            before_egress: !self.dispatched.load(Ordering::SeqCst),
            reason: reason.into(),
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
        return Err(Box::new(ResponseError {
            status: status.as_u16(),
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }));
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
                observation.local_response(
                    "req-owned",
                    428,
                    "credential-guard",
                    Some("approval-owned"),
                    None,
                    "approval required",
                );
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

    #[test]
    fn noncredential_interceptions_retain_distinct_recovery() {
        for (status, addon, approval, retry, expected) in [
            (
                428,
                "network-guard",
                Some("approval-network"),
                None,
                "approval-network",
            ),
            (429, "network-guard", None, Some("60"), "Retry-After 60"),
            (503, "circuit-breaker", None, Some("30"), "Retry-After 30"),
            (403, "service-gateway", None, None, "denied access"),
            (508, "loop-guard", None, None, "failed setup"),
            (503, "policy-checks", None, None, "failed setup"),
        ] {
            let transport = Transport::default();
            transport.local_response(
                "req-owned",
                status,
                addon,
                approval,
                retry,
                "retained cause",
            );
            let proof = transport.refusal_after_stop(true).unwrap();
            assert!(proof.before_egress);
            assert_eq!(proof.blocked_by, addon);
            assert_eq!(proof.reason, "retained cause");
            assert!(proof.recovery().contains(expected), "{proof}");
        }
    }

    #[test]
    fn response_interception_after_dispatch_requires_reconciliation() {
        let transport = Transport::default();
        transport.dispatch();
        transport.local_response(
            "req-owned",
            403,
            "patterns",
            None,
            None,
            "response inspection",
        );
        let proof = transport.refusal_after_stop(true).unwrap();
        assert!(!proof.before_egress);
        assert!(proof.recovery().contains("reconcile"));
    }

    #[test]
    fn intercepted_metadata_read_can_recover_without_claiming_write_uncertainty() {
        let transport = Transport::default();
        transport.dispatch();
        transport.local_response(
            "req-owned",
            403,
            "patterns",
            None,
            None,
            "response inspection",
        );
        let mut proof = transport.refusal_after_stop(true).unwrap();
        proof.method = "GET".into();
        assert!(!proof.before_egress);
        assert!(!proof.recovery().contains("reconcile"));
        assert!(proof.recovery().contains("re-evaluation"));
    }
}
