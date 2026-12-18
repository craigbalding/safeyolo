//! Controlled native TCP/UDS callers prove shared operations. Guest-origin and
//! isolation observations belong to installed_shared_approvals.py on systrap.

use safeyolo_proxy::{Config, Proxy};
use serde_json::{Value, json};
use std::{fs, io, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UnixStream},
    time::timeout,
};

use crate::test_owned_endpoint;

pub(crate) const LIMIT: Duration = Duration::from_secs(5);
pub(crate) const WORKER_ID: &str = "ag-11111111111111111111111111111111";
pub(crate) const HELPER_ID: &str = "ag-22222222222222222222222222222222";
pub(crate) const SECRET: &str = "synthetic-secret-821-do-not-disclose";

pub(crate) struct Reply {
    pub(crate) status: u16,
    pub(crate) head: String,
    pub(crate) body: Vec<u8>,
}
impl Reply {
    pub(crate) fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("JSON response")
    }
    pub(crate) fn id(&self) -> String {
        self.head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("x-safeyolo-request-id"))
            .expect("trusted request ID")
            .1
            .trim()
            .into()
    }
}

async fn response_line(
    stream: &mut (impl AsyncReadExt + Unpin),
    bytes: &mut Vec<u8>,
) -> io::Result<Vec<u8>> {
    let start = bytes.len();
    loop {
        bytes.push(stream.read_u8().await?);
        if bytes[start..].ends_with(b"\r\n") {
            return Ok(bytes[start..bytes.len() - 2].to_vec());
        }
    }
}

async fn response_bytes(
    stream: &mut (impl AsyncReadExt + Unpin),
    bytes: &mut Vec<u8>,
    length: usize,
) -> io::Result<Vec<u8>> {
    let start = bytes.len();
    stream.take(length as u64).read_to_end(bytes).await?;
    let received = bytes.len() - start;
    if received != length {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("truncated body: expected {length} bytes, received {received}"),
        ));
    }
    Ok(bytes[start..].to_vec())
}

async fn receive(stream: &mut (impl AsyncReadExt + Unpin), phase: &str, method: &str) -> Reply {
    let mut bytes = Vec::new();
    let mut status = None;
    let mut framing = "headers".to_owned();
    let result = timeout(LIMIT, async {
        let (head, code) = loop {
            let mut head = String::new();
            loop {
                let line = response_line(stream, &mut bytes).await?;
                head.push_str(
                    std::str::from_utf8(&line)
                        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?,
                );
                head.push_str("\r\n");
                if line.is_empty() {
                    break;
                }
            }
            let code = head
                .split_whitespace()
                .nth(1)
                .and_then(|value| value.parse::<u16>().ok())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "HTTP status"))?;
            status = Some(code);
            if !(100..200).contains(&code) || code == 101 {
                break (head, code);
            }
        };
        let header = |name: &str| {
            head.lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.trim())
        };
        let body = if method == "HEAD"
            || (method == "CONNECT" && (200..300).contains(&code))
            || matches!(code, 101 | 204 | 304)
        {
            framing = "no HTTP body".into();
            Vec::new()
        } else if let Some(encoding) = header("transfer-encoding") {
            framing = format!("transfer-encoding={encoding}");
            if encoding
                .split(',')
                .next_back()
                .is_some_and(|value| value.trim().eq_ignore_ascii_case("chunked"))
            {
                let mut body = Vec::new();
                loop {
                    framing = "chunked length".into();
                    let line = response_line(stream, &mut bytes).await?;
                    let length = std::str::from_utf8(&line)
                        .ok()
                        .and_then(|line| line.split(';').next())
                        .and_then(|value| usize::from_str_radix(value.trim(), 16).ok())
                        .ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidData, "chunk length")
                        })?;
                    if length == 0 {
                        framing = "chunked trailers".into();
                        while !response_line(stream, &mut bytes).await?.is_empty() {}
                        break;
                    }
                    framing = format!("chunked body: chunk length={length}");
                    body.extend(response_bytes(stream, &mut bytes, length).await?);
                    framing = "chunk terminator".into();
                    if !response_line(stream, &mut bytes).await?.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunk terminator",
                        ));
                    }
                }
                body
            } else {
                let start = bytes.len();
                stream.read_to_end(&mut bytes).await?;
                bytes[start..].to_vec()
            }
        } else if let Some(length) = header("content-length") {
            framing = format!("content-length={length}");
            let length = length
                .parse::<usize>()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            response_bytes(stream, &mut bytes, length).await?
        } else {
            framing = "connection-close body".into();
            let start = bytes.len();
            stream.read_to_end(&mut bytes).await?;
            bytes[start..].to_vec()
        };
        Ok(Reply {
            status: code,
            head,
            body,
        })
    })
    .await;
    let headers_complete = bytes.windows(4).any(|part| part == b"\r\n\r\n");
    match result {
        Ok(Ok(reply)) => reply,
        Ok(Err(error)) => panic!(
            "{phase}: response read failed ({:?}: {error}; bytes={}, status={status:?}, headers_complete={headers_complete}, framing={framing})",
            error.kind(),
            bytes.len()
        ),
        Err(_) => panic!(
            "{phase}: response timed out (bytes={}, status={status:?}, headers_complete={headers_complete}, framing={framing})",
            bytes.len()
        ),
    }
}

#[cfg(test)]
mod response_reader_tests {
    use super::*;

    async fn response(wire: &[u8]) -> (tokio::io::DuplexStream, tokio::io::DuplexStream) {
        let (reader, mut peer) = tokio::io::duplex(4096);
        peer.write_all(wire).await.unwrap();
        (reader, peer)
    }

    #[tokio::test(start_paused = true)]
    async fn framed_responses_finish_before_connection_close() {
        for wire in [
            b"HTTP/1.1 428 Approval Required\r\nContent-Length: 2\r\n\r\n{}".as_slice(),
            b"HTTP/1.1 428 Approval Required\r\nTransfer-Encoding: ChUnKeD\r\n\r\n1;fixture=yes\r\n{\r\n1\r\n}\r\n0\r\nX-Fixture: done\r\n\r\n",
        ] {
            let (mut reader, _peer) = response(wire).await;
            let reply = timeout(
                Duration::from_millis(100),
                receive(&mut reader, "framed fixture", "CONNECT"),
            )
            .await
            .expect("a framed refusal must finish without EOF");
            assert_eq!(reply.status, 428);
            assert_eq!(reply.json(), json!({}));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn empty_responses_and_successful_connect_leave_following_bytes_unread() {
        for (method, head) in [
            ("GET", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
            ("GET", "HTTP/1.1 204 No Content\r\n\r\n"),
            ("GET", "HTTP/1.1 304 Not Modified\r\n\r\n"),
            ("HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n"),
            ("CONNECT", "HTTP/1.1 200 Connection Established\r\n\r\n"),
        ] {
            let (mut reader, _peer) = response(format!("{head}opaque").as_bytes()).await;
            let reply = timeout(
                Duration::from_millis(100),
                receive(&mut reader, "empty fixture", method),
            )
            .await
            .expect("response has no HTTP body");
            assert!(reply.body.is_empty());
            let mut opaque = [0; 6];
            timeout(Duration::from_millis(100), reader.read_exact(&mut opaque))
                .await
                .expect("tunnel bytes must remain available")
                .unwrap();
            assert_eq!(&opaque, b"opaque");
        }
    }

    #[tokio::test]
    async fn connection_close_still_frames_a_body_without_a_length() {
        let (mut reader, peer) = response(b"HTTP/1.1 200 OK\r\n\r\nclosed").await;
        drop(peer);
        assert_eq!(
            receive(&mut reader, "close fixture", "GET").await.body,
            b"closed"
        );
    }

    #[tokio::test]
    #[should_panic(expected = "truncated body: expected 4 bytes, received 3")]
    async fn truncated_content_length_fails() {
        let (mut reader, peer) =
            response(b"HTTP/1.1 428 Approval Required\r\nContent-Length: 4\r\n\r\nabc").await;
        drop(peer);
        receive(&mut reader, "truncated fixture", "CONNECT").await;
    }

    #[tokio::test]
    #[should_panic(expected = "truncated body: expected 4 bytes, received 3")]
    async fn truncated_chunk_data_fails() {
        let (mut reader, peer) = response(
            b"HTTP/1.1 428 Approval Required\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabc",
        )
        .await;
        drop(peer);
        receive(&mut reader, "truncated fixture", "CONNECT").await;
    }

    #[tokio::test]
    async fn incomplete_or_invalid_chunk_framing_fails() {
        for (body, expected) in [
            ("2\r\n{}", "framing=chunk terminator"),
            ("2\r\n{}\r\n", "UnexpectedEof"),
            ("0\r\nX-Fixture: incomplete\r\n", "framing=chunked trailers"),
            ("invalid\r\n", "InvalidData: chunk length"),
        ] {
            let wire = format!(
                "HTTP/1.1 428 Approval Required\r\nTransfer-Encoding: chunked\r\n\r\n{body}"
            );
            let (mut reader, peer) = response(wire.as_bytes()).await;
            drop(peer);
            let error = tokio::spawn(async move {
                receive(&mut reader, "chunk fixture", "CONNECT").await;
            })
            .await
            .expect_err("incomplete or invalid framing must fail")
            .into_panic();
            let message = error.downcast_ref::<String>().unwrap();
            assert!(message.contains(expected), "{message}");
        }
    }

    #[tokio::test(start_paused = true)]
    #[should_panic(expected = "status=Some(428), headers_complete=true, framing=content-length=4")]
    async fn incomplete_body_timeout_retains_framing_details() {
        let (mut reader, _peer) =
            response(b"HTTP/1.1 428 Approval Required\r\nContent-Length: 4\r\n\r\nabc").await;
        receive(&mut reader, "timeout fixture", "CONNECT").await;
    }
}

pub(crate) struct Fixture {
    pub(crate) root: tempfile::TempDir,
    pub(crate) proxy: Proxy,
    pub(crate) admin: u16,
    pub(crate) address: std::net::SocketAddr,
    pub(crate) origin: Arc<tokio::net::TcpListener>,
    pub(crate) config: Config,
}
impl Fixture {
    pub(crate) async fn new() -> Self {
        Self::with_retention(1000).await
    }

    pub(crate) async fn with_retention(max_flows: usize) -> Self {
        Self::configured(max_flows, false).await
    }

    pub(crate) async fn configured(max_flows: usize, installed_settings: bool) -> Self {
        Self::with_policy_path(max_flows, installed_settings, "policy.toml").await
    }

    pub(crate) async fn with_policy_path(
        max_flows: usize,
        installed_settings: bool,
        policy_name: &str,
    ) -> Self {
        let root = tempfile::tempdir().unwrap();
        let policy_path = root.path().join(policy_name);
        fs::create_dir_all(policy_path.parent().unwrap()).unwrap();
        let data = root.path().join("data");
        fs::create_dir(&data).unwrap();
        fs::write(
            data.join("instance_id"),
            "sy-11111111111111111111111111111111",
        )
        .unwrap();
        fs::write(
            root.path().join("config.toml"),
            "policy_file='policy.toml'\n",
        )
        .unwrap();
        fs::create_dir(root.path().join("builtin-services")).unwrap();
        fs::create_dir(root.path().join("services")).unwrap();
        fs::write(data.join("agent_token"), "synthetic-agent-token").unwrap();
        fs::write(root.path().join("admin_token"), "synthetic-operator-token").unwrap();
        let (origin, address) = test_owned_endpoint::bind().await;
        fs::write(&policy_path, format!(
            "budget=40\n[hosts]\n'{address}'={{egress='prompt'}}\n[agents.worker]\nagent_id='{WORKER_ID}'\n[agents.helper]\nagent_id='{HELPER_ID}'\n[agents.peer]\nagent_id='ag-33333333333333333333333333333333'\n[controls.credentials]\nenabled=false\n"
        )).unwrap();
        let mut config: Config = serde_json::from_value(json!({
            "native_product":true,"data_dir":data,"flow_pruner_max":max_flows,"policy_file":policy_path,
            "listeners":(["worker","helper","peer"].map(|name| json!({"agent_id":name,"socket_path":root.path().join(format!("{name}.sock"))}))),
            "admin_port":0,"admin_api_token_file":root.path().join("admin_token"),
            "readiness_file":root.path().join("ready.json"),"audit_log_path":root.path().join("audit.jsonl"),
            "circuit_breaker_enabled":false,
            "flow_store_enabled":true,"flow_store_db_path":root.path().join("flows.sqlite3")
            ,"gateway_builtin_services_dir":root.path().join("builtin-services"),"gateway_services_dir":root.path().join("services")
        })).unwrap();
        config.native_config_dir = Some(root.path().to_owned());
        if installed_settings {
            config.native_settings = Some(Default::default());
        }
        let proxy = Proxy::start(config.clone()).await.unwrap();
        let ready: Value =
            serde_json::from_slice(&fs::read(root.path().join("ready.json")).unwrap()).unwrap();
        let admin = ready["admin_port"]
            .as_u64()
            .expect("bound admin")
            .try_into()
            .unwrap();
        Self {
            root,
            proxy,
            admin,
            address,
            origin: Arc::new(origin),
            config,
        }
    }

    pub(crate) fn source(&self) -> String {
        fs::read_to_string(self.config.policy_file.as_ref().unwrap()).unwrap()
    }

    #[allow(
        dead_code,
        reason = "Only shared and delegated approval tests make audit unavailable."
    )]
    pub(crate) fn make_audit_unavailable(&self) {
        let directory = self.root.path().join("unavailable-audit");
        fs::create_dir(&directory).unwrap();
        let replacement = self.root.path().join("audit-replacement");
        std::os::unix::fs::symlink(directory, &replacement).unwrap();
        // Replace the destination atomically. A missing-path gap would let
        // the active writer recreate the file before the test can block it.
        fs::rename(replacement, self.root.path().join("audit.jsonl")).unwrap();
    }

    pub(crate) async fn agent(
        &self,
        agent: &str,
        method: &str,
        path: &str,
        value: Option<Value>,
    ) -> Reply {
        let body = value.map(|value| value.to_string()).unwrap_or_default();
        let mut stream = UnixStream::connect(self.root.path().join(format!("{agent}.sock")))
            .await
            .unwrap();
        stream.write_all(format!("{method} http://_safeyolo.proxy.internal{path} HTTP/1.1\r\nHost: _safeyolo.proxy.internal\r\nAuthorization: Bearer synthetic-agent-token\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
        receive(
            &mut stream,
            &format!("agent API {agent} {method} {path}"),
            method,
        )
        .await
    }

    pub(crate) async fn admin(&self, method: &str, path: &str, value: Option<Value>) -> Reply {
        self.admin_with_token("synthetic-operator-token", method, path, value)
            .await
    }

    pub(crate) async fn admin_with_token(
        &self,
        token: &str,
        method: &str,
        path: &str,
        value: Option<Value>,
    ) -> Reply {
        let body = value.map(|value| value.to_string()).unwrap_or_default();
        let mut stream = TcpStream::connect(("127.0.0.1", self.admin)).await.unwrap();
        stream.write_all(format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
        receive(&mut stream, &format!("admin API {method} {path}"), method).await
    }

    pub(crate) async fn network(&self, agent: &str, address: std::net::SocketAddr) -> Reply {
        self.request(agent, address, "GET", "/marker", "").await
    }

    pub(crate) async fn request(
        &self,
        agent: &str,
        address: std::net::SocketAddr,
        method: &str,
        path: &str,
        headers: &str,
    ) -> Reply {
        let mut stream = UnixStream::connect(self.root.path().join(format!("{agent}.sock")))
            .await
            .unwrap();
        stream.write_all(format!("{method} http://{address}{path} HTTP/1.1\r\nHost: {address}\r\n{headers}Content-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        receive(
            &mut stream,
            &format!("gateway {agent} {method} {path}"),
            method,
        )
        .await
    }

    pub(crate) async fn apply(&self, source: &str) {
        let result = self
            .admin(
                "PUT",
                "/admin/policy/baseline",
                Some(json!({"source":source})),
            )
            .await;
        assert_eq!(result.status, 200, "{}", result.json());
    }

    pub(crate) async fn selected(&self) -> String {
        let blocked = self.network("worker", self.address).await;
        assert_eq!(blocked.status, 428);
        assert!(
            timeout(Duration::from_millis(30), self.origin.accept())
                .await
                .is_err(),
            "blocked request reached origin"
        );
        let id = blocked.id();
        assert_eq!(
            self.agent("helper", "GET", &format!("/approvals/{id}"), None)
                .await
                .status,
            404
        );
        let mut source = self.source();
        source = source.replace(&format!("agent_id='{HELPER_ID}'"), &format!(
            "agent_id='{HELPER_ID}'\nevidence_reads=[{{reader_id='{HELPER_ID}',agent='worker',agent_id='{WORKER_ID}',request_id='{id}',reads=['diagnostic','approval']}}]"));
        self.apply(&source).await;
        let preview = self
            .agent("helper", "GET", &format!("/approvals/{id}"), None)
            .await;
        assert_eq!(preview.status, 200, "{}", preview.json());
        assert!(
            preview.json()["effect"]
                .as_str()
                .unwrap()
                .contains("reusable network access")
        );
        assert_eq!(preview.json()["action"]["agent_id"], WORKER_ID);
        id
    }

    pub(crate) async fn prepare(&self, id: &str, reason: &str) -> Reply {
        let action = self
            .agent("helper", "GET", &format!("/approvals/{id}"), None)
            .await
            .json()["action"]
            .clone();
        self.agent(
            "helper",
            "POST",
            &format!("/approvals/{id}/prepare"),
            Some(json!({"action":action,"reason":reason})),
        )
        .await
    }

    pub(crate) async fn resolve(&self, id: &str, decision: &str) -> Reply {
        self.admin(
            "POST",
            &format!("/admin/approvals/{id}"),
            Some(json!({"decision":decision})),
        )
        .await
    }

    pub(crate) async fn stop(self) {
        self.proxy.shutdown().await;
    }

    pub(crate) async fn restart(self) -> Self {
        let Self {
            root,
            proxy,
            address,
            origin,
            config,
            ..
        } = self;
        proxy.shutdown().await;
        let proxy = Proxy::start(config.clone()).await.unwrap();
        let ready: Value =
            serde_json::from_slice(&fs::read(root.path().join("ready.json")).unwrap()).unwrap();
        Self {
            root,
            proxy,
            address,
            origin,
            admin: ready["admin_port"].as_u64().unwrap().try_into().unwrap(),
            config,
        }
    }
}
