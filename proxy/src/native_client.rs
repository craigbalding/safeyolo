//! Native operator and Helper transports. Caller credentials stay distinct.

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{io::Write, path::Path, time::Duration};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, Response, body::Incoming};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::{Error, native_config};

const TIMEOUT: Duration = Duration::from_secs(5);

mod diagnostics;
pub(crate) use diagnostics::{ApiError, tool_failure};

struct JsonReply {
    status: u16,
    value: Value,
    request_id: Option<String>,
    details_limited: bool,
}

struct ApiResponseHead {
    status: hyper::StatusCode,
    request_id: Option<String>,
    correlation: &'static str,
    blocked_by: Option<String>,
    retry_after: Option<String>,
}

struct ReplyLimits {
    timeout: Duration,
    bytes: usize,
}

pub(crate) struct ProbeReply {
    pub status: u16,
    pub request_id: Option<String>,
    pub body_complete: bool,
}

/// Exercise the ordinary request path on a configured agent listener. The
/// reserved host has its own transport backstop and never needs external DNS.
pub(crate) async fn pipeline_probe(socket: &Path) -> Result<ProbeReply, Error> {
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    let (response, _driver) = tokio::time::timeout_at(deadline, async {
        let socket = safeyolo_local_transport::Stream::connect(socket).await?;
        let (mut client, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(socket)).await?;
        let driver = Connection(tokio::spawn(connection));
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!("http://{}/__pipeline_probe", crate::PROBE_HOST))
            .header("host", crate::PROBE_HOST)
            .header("x-safeyolo-trace", "1")
            .header(
                crate::test_context::HEADER,
                "run=doctor;agent=doctor;test=pipeline-probe",
            )
            .header("connection", "close")
            .body(Full::new(Bytes::new()))?;
        let response = client.send_request(request).await?;
        Ok::<_, Error>((response, driver))
    })
    .await??;
    let status = response.status().as_u16();
    let request_id = response
        .headers()
        .get("x-safeyolo-request-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| crate::agent_api::valid_request_id(value))
        .map(str::to_owned);
    // Keep correlation even when a local block or a broken body prevented a
    // clean sink response. Doctor still retrieves and classifies that trace.
    let body_complete = tokio::time::timeout_at(deadline, response.into_body().collect())
        .await
        .is_ok_and(|body| body.is_ok());
    Ok(ProbeReply {
        status,
        request_id,
        body_complete,
    })
}

struct Connection(tokio::task::JoinHandle<Result<(), hyper::Error>>);
impl Drop for Connection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Json(Value);
impl Drop for Json {
    fn drop(&mut self) {
        crate::credentials::wipe_json(&mut self.0);
    }
}

async fn send<IO>(
    socket: IO,
    host: &str,
    path: &str,
    token: &str,
    method: Method,
    mut body: Value,
) -> Result<(Response<Incoming>, Connection), Error>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let bytes = if method == Method::GET && body.is_null() {
        Ok(Vec::new())
    } else {
        serde_json::to_vec(&body)
    };
    crate::credentials::wipe_json(&mut body);
    let bytes = Zeroizing::new(bytes?);
    let (mut client, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(socket)).await?;
    let driver = Connection(tokio::spawn(connection));
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", host)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("user-agent", "SafeYolo")
        .header("connection", "close")
        .body(Full::new(Bytes::from_owner(bytes)))?;
    let response = client.send_request(request).await?;
    Ok((response, driver))
}

async fn json(
    response: Response<Incoming>,
    deadline: tokio::time::Instant,
    token: &str,
    max_success_bytes: usize,
) -> Result<JsonReply, Error> {
    let status = response.status();
    // Only the local response header supplies correlation. An error body or
    // caller-supplied identifier cannot select another request's evidence.
    let mut identifiers = response.headers().get_all("x-safeyolo-request-id").iter();
    let identifier = identifiers.next();
    let request_id = identifier
        .and_then(|value| value.to_str().ok())
        .filter(|value| crate::agent_api::valid_request_id(value))
        .filter(|_| identifiers.next().is_none())
        .map(str::to_owned);
    let correlation = match (identifier, request_id.as_ref()) {
        (None, _) => "missing",
        (_, None) => "invalid",
        _ => "validated_response_header",
    };
    let [blocked_by, retry_after] = ["x-blocked-by", "retry-after"].map(|name| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    });
    let head = ApiResponseHead {
        status,
        request_id,
        correlation,
        blocked_by,
        retry_after,
    };
    let limit = if status.is_success() {
        max_success_bytes
    } else {
        diagnostics::MAX_RESPONSE_BYTES
    };
    let body = tokio::time::timeout_at(deadline, async {
        Ok::<_, Error>(
            http_body_util::Limited::new(response.into_body(), limit)
                .collect()
                .await?
                .to_bytes(),
        )
    })
    .await
    .unwrap_or_else(|error| Err(error.into()));
    let bytes = match body {
        Ok(bytes) => bytes,
        Err(error) => {
            let body_state = if error.is::<http_body_util::LengthLimitError>() {
                "too_large"
            } else {
                "incomplete"
            };
            return Err(ApiError::new(
                head,
                Value::Null,
                body_state,
                Some((error.to_string(), error.is::<tokio::time::error::Elapsed>())),
                token,
            )
            .into());
        }
    };
    let value = serde_json::from_slice::<Value>(&bytes);
    if !status.is_success() || value.is_err() {
        let state = if bytes.is_empty() {
            "empty"
        } else if value.is_err() {
            "malformed"
        } else {
            "json"
        };
        let parse_error = if status.is_success() {
            value.as_ref().err().map(ToString::to_string)
        } else {
            None
        };
        return Err(ApiError::new(
            head,
            value.unwrap_or(Value::Null),
            state,
            parse_error.map(|error| (error, false)),
            token,
        )
        .into());
    }
    let mut value = value?;
    let details_limited =
        max_success_bytes != usize::MAX && diagnostics::protect(&mut value, token);
    Ok(JsonReply {
        status: status.as_u16(),
        value,
        request_id: head.request_id,
        details_limited,
    })
}

pub(crate) async fn operator_socket(
    config_path: &Path,
) -> Result<(tokio::net::TcpStream, String, Zeroizing<String>), Error> {
    let config = native_config::read(config_path)?;
    let configured_port = config.admin_port.ok_or("Admin API is disabled")?;
    let port = if configured_port == 0 {
        let readiness: Value = serde_json::from_slice(&std::fs::read(&config.readiness_file)?)?;
        readiness
            .get("admin_port")
            .and_then(Value::as_u64)
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port != 0)
            .ok_or("readiness does not name an Admin API port")?
    } else {
        configured_port
    };
    let token = Zeroizing::new(std::fs::read_to_string(
        config
            .admin_api_token_file
            .ok_or("Admin API token path is missing")?,
    )?);
    if token.trim().is_empty() {
        return Err("Admin API token is empty".into());
    }
    let socket = tokio::time::timeout(TIMEOUT, tokio::net::TcpStream::connect(("127.0.0.1", port)))
        .await??;
    Ok((socket, format!("127.0.0.1:{port}"), token))
}

pub async fn admin(
    config_path: &Path,
    path: &str,
    method: Method,
    body: Value,
    timeout: Duration,
) -> Result<Value, Error> {
    let mut body = Json(body);
    let (socket, host, token) = operator_socket(config_path).await?;
    send_json(
        socket,
        &host,
        path,
        token.trim(),
        method,
        std::mem::take(&mut body.0),
        timeout,
    )
    .await
}

pub(crate) async fn pending_approvals(config_path: &Path) -> Result<Value, Error> {
    admin(
        config_path,
        "/admin/approvals",
        Method::GET,
        Value::Null,
        Duration::from_secs(5),
    )
    .await
    .map_err(|error| {
        format!("Could not list pending approvals ({error}). Current queue state is unknown. Retry the list or use `safeyolo approvals show ID` for a known request.").into()
    })
}

/// Stream into a same-directory temporary file. A missing or truncated export
/// cannot replace a previous file with an empty or partial successful result.
pub async fn export(config_path: &Path, path: &str, destination: &Path) -> Result<u64, Error> {
    let (socket, host, token) = operator_socket(config_path).await?;
    let (response, _connection) = tokio::time::timeout(
        TIMEOUT,
        send(socket, &host, path, token.trim(), Method::GET, Value::Null),
    )
    .await??;
    if !response.status().is_success() {
        json(
            response,
            tokio::time::Instant::now() + TIMEOUT,
            token.trim(),
            usize::MAX,
        )
        .await?;
        return Err("export unavailable".into());
    }
    let destination = if std::fs::symlink_metadata(destination)
        .is_ok_and(|metadata| metadata.file_type().is_symlink())
    {
        destination.canonicalize()?
    } else {
        destination.to_owned()
    };
    let permissions = match std::fs::metadata(&destination) {
        Ok(metadata) => Some(metadata.permissions()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    builder.permissions(std::fs::Permissions::from_mode(0o666));
    let mut temporary = builder.tempfile_in(parent)?;
    let mut body = response.into_body();
    let mut written = 0;
    while let Some(frame) = tokio::time::timeout(TIMEOUT, body.frame()).await? {
        if let Ok(data) = frame?.into_data() {
            temporary.write_all(&data)?;
            written += data.len() as u64;
        }
    }
    if let Some(permissions) = permissions {
        temporary.as_file().set_permissions(permissions)?;
    }
    temporary.as_file().sync_all()?;
    temporary.persist(&destination)?;
    Ok(written)
}

pub async fn send_json<IO>(
    socket: IO,
    host: &str,
    path: &str,
    token: &str,
    method: Method,
    body: Value,
    timeout: Duration,
) -> Result<Value, Error>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    Ok(send_reply(
        socket,
        host,
        path,
        token,
        method,
        body,
        ReplyLimits {
            timeout,
            bytes: usize::MAX,
        },
    )
    .await?
    .value)
}

async fn send_reply<IO>(
    socket: IO,
    host: &str,
    path: &str,
    token: &str,
    method: Method,
    body: Value,
    limits: ReplyLimits,
) -> Result<JsonReply, Error>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // Keep Tokio's existing handling of durations beyond Instant's range.
    let deadline = tokio::time::sleep(limits.timeout).deadline();
    let (response, _connection) =
        tokio::time::timeout_at(deadline, send(socket, host, path, token, method, body)).await??;
    json(response, deadline, token, limits.bytes).await
}

/// HTTP status and retry timing, without response bodies or credentials.
#[derive(Debug)]
pub(crate) struct RestStatusError {
    pub status: u16,
    pub retry_after: Option<Duration>,
}
impl std::fmt::Display for RestStatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "REST request failed with HTTP {}", self.status)
    }
}
impl std::error::Error for RestStatusError {}

fn retry_after(value: &str) -> Option<Duration> {
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let format = time::format_description::parse_borrowed::<2>(
        "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT",
    )
    .ok()?;
    let date = time::PrimitiveDateTime::parse(value, &format)
        .ok()?
        .assume_utc();
    Some(Duration::from_secs_f64(
        (date - time::OffsetDateTime::now_utc())
            .as_seconds_f64()
            .max(0.0),
    ))
}

/// Host REST requests use the configured HTTPS proxy and native TLS trust.
/// There are no redirects or automatic retries. Callers reconcile uncertain
/// writes. Credentials are header-only.
pub(crate) async fn https_json(
    url: &str,
    token: &str,
    method: Method,
    body: Value,
) -> Result<Value, Error> {
    https_json_from(url, token, method, body, HttpsRoute::default()).await
}

/// A native agent adapter uses the same attributed listener as its Agent API
/// client. It requires that proxy route and never falls back to direct egress.
pub(crate) async fn gateway_json(
    socket: Option<&Path>,
    url: &str,
    token: &str,
) -> Result<Value, Error> {
    https_json_from(
        url,
        token,
        Method::GET,
        Value::Null,
        HttpsRoute {
            proxy_socket: socket,
            require_proxy: true,
            max_response_bytes: 1024 * 1024,
        },
    )
    .await
}

struct HttpsRoute<'a> {
    proxy_socket: Option<&'a Path>,
    require_proxy: bool,
    max_response_bytes: usize,
}
impl Default for HttpsRoute<'_> {
    fn default() -> Self {
        Self {
            proxy_socket: None,
            require_proxy: false,
            max_response_bytes: usize::MAX,
        }
    }
}

async fn https_json_from(
    url: &str,
    token: &str,
    method: Method,
    body: Value,
    route: HttpsRoute<'_>,
) -> Result<Value, Error> {
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let uri: hyper::Uri = url.parse()?;
    if uri.scheme_str() != Some("https") || uri.authority().is_none_or(|a| a.as_str().contains('@'))
    {
        return Err("REST destination must be HTTPS without credentials".into());
    }
    let host = uri
        .host()
        .ok_or("REST destination has no host")?
        .trim_matches(['[', ']'])
        .to_owned();
    let authority = uri
        .authority()
        .ok_or("REST destination has no authority")?
        .as_str()
        .to_owned();
    let path = uri.path_and_query().map_or("/", |p| p.as_str());
    let ca = std::env::var_os("SSL_CERT_FILE").or_else(|| std::env::var_os("REQUESTS_CA_BUNDLE"));
    let parent_tls = crate::http::client_tls(ca.as_deref().map(Path::new))?;
    let tls = parent_tls.clone();
    let timeout = Duration::from_secs(15);
    tokio::time::timeout(timeout, async {
        let proxy = ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"]
            .into_iter()
            .find_map(|key| std::env::var(key).ok().filter(|v| !v.is_empty()));
        let proxy_stream: Option<(crate::tunnels::BoxStream, Option<Zeroizing<String>>)> =
            if let Some(socket) = route.proxy_socket {
                Some((
                    Box::new(safeyolo_local_transport::Stream::connect(socket).await?),
                    None,
                ))
            } else if let Some(proxy) = proxy {
                let proxy: hyper::Uri = proxy.parse()?;
                let route = proxy.authority().ok_or("invalid HTTPS proxy route")?;
                let (credentials, route) = route
                    .as_str()
                    .rsplit_once('@')
                    .map_or((None, route.as_str()), |(c, r)| (Some(c), r));
                let route: hyper::http::uri::Authority = route.parse()?;
                let proxy_host = route.host().trim_matches(['[', ']']).to_owned();
                let encrypted = match proxy.scheme_str() {
                    Some("http") => false,
                    Some("https") => true,
                    _ => return Err("HTTPS proxy route must use HTTP or HTTPS".into()),
                };
                let stream = tokio::net::TcpStream::connect((
                    proxy_host.as_str(),
                    route.port_u16().unwrap_or(if encrypted { 443 } else { 80 }),
                ))
                .await?;
                let stream: crate::tunnels::BoxStream = if encrypted {
                    Box::new(
                        tokio_rustls::TlsConnector::from(parent_tls.clone())
                            .connect(ServerName::try_from(proxy_host)?, stream)
                            .await?,
                    )
                } else {
                    Box::new(stream)
                };
                Some((
                    stream,
                    credentials.map(|value| Zeroizing::new(value.to_owned())),
                ))
            } else {
                None
            };
        let socket: crate::tunnels::BoxStream = if let Some((mut stream, credentials)) =
            proxy_stream
        {
            let destination = if uri.port_u16().is_some() {
                authority.clone()
            } else {
                format!("{authority}:443")
            };
            let mut request = Zeroizing::new(format!(
                "CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n"
            ));
            if let Some(credentials) = credentials.as_ref() {
                use base64::Engine;
                let decoded = percent_encoding::percent_decode_str(credentials).decode_utf8()?;
                request.push_str(&format!(
                    "Proxy-Authorization: Basic {}\r\n",
                    base64::engine::general_purpose::STANDARD.encode(decoded.as_bytes())
                ));
            }
            request.push_str("\r\n");
            stream.write_all(request.as_bytes()).await?;
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                if head.len() >= 16384 {
                    return Err("HTTPS proxy response headers exceed limit".into());
                }
                head.push(stream.read_u8().await?);
            }
            let mut status_line = std::str::from_utf8(&head)?
                .split("\r\n")
                .next()
                .ok_or("HTTPS proxy response is missing its status")?
                .split(' ');
            if !matches!(status_line.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
                return Err("HTTPS proxy response is invalid".into());
            }
            let status = status_line.next().and_then(|v| v.parse::<u16>().ok());
            if !status.is_some_and(|v| (200..300).contains(&v)) {
                return Err(RestStatusError {
                    status: status.ok_or("HTTPS proxy response is invalid")?,
                    retry_after: None,
                }
                .into());
            }
            stream
        } else {
            if route.require_proxy {
                return Err("GitHub work reads require the caller's configured proxy route".into());
            }
            Box::new(
                tokio::net::TcpStream::connect((host.as_str(), uri.port_u16().unwrap_or(443)))
                    .await?,
            )
        };
        let socket = tokio_rustls::TlsConnector::from(tls)
            .connect(ServerName::try_from(host)?, socket)
            .await?;
        let (response, _connection) = send(socket, &authority, path, token, method, body).await?;
        let status = response.status();
        if !matches!(status.as_u16(), 200 | 201) {
            return Err(RestStatusError {
                status: status.as_u16(),
                retry_after: response
                    .headers()
                    .get(hyper::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .and_then(retry_after),
            }
            .into());
        }
        let bytes = http_body_util::Limited::new(response.into_body(), route.max_response_bytes)
            .collect()
            .await?
            .to_bytes();
        Ok(serde_json::from_slice(&bytes)?)
    })
    .await?
}

/// The guest uses its existing proxy route and Agent API token. It never reads
/// instance configuration or the operator token, even on an operator host.
pub async fn helper(
    socket: Option<&Path>,
    token_file: &Path,
    path: &str,
    method: Method,
    body: Value,
) -> Result<Value, Error> {
    helper_timeout(socket, token_file, path, method, body, TIMEOUT).await
}

/// Coord long polls use the same authenticated guest transport with their
/// explicit deadline. A failed write is never retried by this client.
pub async fn helper_timeout(
    socket: Option<&Path>,
    token_file: &Path,
    path: &str,
    method: Method,
    body: Value,
    timeout: Duration,
) -> Result<Value, Error> {
    match helper_reply(socket, token_file, path, method, body, timeout, usize::MAX).await {
        Ok(reply) => Ok(reply.value),
        Err(error) => {
            let mut error = match error.downcast::<ApiError>() {
                Ok(error) => error,
                Err(error) => return Err(error),
            };
            let diagnostic_read = path
                .split('?')
                .next()
                .is_some_and(|path| path.trim_end_matches('/') == "/explain");
            if error.status == 503 && !diagnostic_read {
                error.diagnostic = Some(diagnostics::collect(socket, token_file, &error).await);
            }
            Err(error)
        }
    }
}

async fn helper_reply(
    socket: Option<&Path>,
    token_file: &Path,
    path: &str,
    method: Method,
    body: Value,
    timeout: Duration,
    max_success_bytes: usize,
) -> Result<JsonReply, Error> {
    let token = Zeroizing::new(tokio::fs::read_to_string(token_file).await?);
    if token.trim().is_empty() {
        return Err("Agent API token is empty".into());
    }
    let host = "_safeyolo.proxy.internal";
    if let Some(socket) = socket {
        let stream =
            tokio::time::timeout(TIMEOUT, safeyolo_local_transport::Stream::connect(socket))
                .await??;
        return send_reply(
            stream,
            host,
            path,
            token.trim(),
            method,
            body,
            ReplyLimits {
                timeout,
                bytes: max_success_bytes,
            },
        )
        .await;
    }
    let proxy: hyper::Uri = std::env::var("HTTP_PROXY")
        .or_else(|_| std::env::var("http_proxy"))
        .map_err(|_| "Helper requires the guest's configured HTTP_PROXY or --socket")?
        .parse()?;
    if proxy.scheme_str() != Some("http")
        || proxy
            .authority()
            .is_none_or(|authority| authority.as_str().contains('@'))
    {
        return Err("Helper requires its existing plain HTTP proxy route".into());
    }
    let stream = tokio::time::timeout(
        TIMEOUT,
        tokio::net::TcpStream::connect((
            proxy.host().ok_or("proxy host is missing")?,
            proxy.port_u16().unwrap_or(80),
        )),
    )
    .await??;
    send_reply(
        stream,
        host,
        &format!("http://{host}{path}"),
        token.trim(),
        method,
        body,
        ReplyLimits {
            timeout,
            bytes: max_success_bytes,
        },
    )
    .await
}

/// Authenticated local attachment to the same Admin stream as Commander.
pub(crate) struct OperatorEvents {
    read: crate::websocket::Reader<tokio::io::ReadHalf<TokioIo<hyper::upgrade::Upgraded>>>,
    write: crate::websocket::Writer<tokio::io::WriteHalf<TokioIo<hyper::upgrade::Upgraded>>>,
}
pub(crate) async fn operator_events(config: &Path) -> Result<OperatorEvents, Error> {
    event_stream(config, "/admin/events").await
}
pub(crate) async fn event_stream(config: &Path, path: &str) -> Result<OperatorEvents, Error> {
    tokio::time::timeout(TIMEOUT, async {
        let (socket, host, token) = operator_socket(config).await?;
        let (mut client, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(socket)).await?;
        let driver = Connection(tokio::spawn(connection.with_upgrades()));
        let mut request = Request::builder()
            .uri(path)
            .header("host", host)
            .header("authorization", format!("Bearer {}", token.trim()))
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header(
                "sec-websocket-key",
                tungstenite::handshake::client::generate_key(),
            )
            .body(Full::new(Bytes::new()))?;
        let handshake = crate::websocket::Handshake::request(&mut request)?;
        let mut response = client.send_request(request).await?;
        handshake.response(&response)?;
        let upgraded = hyper::upgrade::on(&mut response).await?;
        drop(driver);
        let (read, write) = tokio::io::split(TokioIo::new(upgraded));
        Ok(OperatorEvents {
            read: crate::websocket::Reader::new(read, false, None),
            write: crate::websocket::Writer::new(write, true, None),
        })
    })
    .await?
}
impl OperatorEvents {
    pub(crate) async fn next(&mut self) -> Result<Value, Error> {
        loop {
            match self.read.read().await? {
                crate::websocket::Event::Message(message) => return Ok(message.with_text(|text| serde_json::from_str::<Value>(text))??),
                crate::websocket::Event::Ping(bytes) => {
                    tokio::time::timeout(TIMEOUT,self.write.control(tungstenite::protocol::frame::coding::Control::Pong,&bytes)).await??;
                },
                crate::websocket::Event::Pong(_) => {},
                crate::websocket::Event::Close(_) => return Err("operator stream closed; reconnect to refresh current work; history may be missing".into()),
            }
        }
    }
}

#[cfg(test)]
mod rest_tests {
    use super::*;

    #[test]
    fn retry_after_seconds_and_http_date() {
        assert_eq!(retry_after("120"), Some(Duration::from_secs(120)));
        assert_eq!(
            retry_after("Wed, 21 Oct 2015 07:28:00 GMT"),
            Some(Duration::ZERO)
        );
        let future = time::OffsetDateTime::now_utc() + time::Duration::seconds(120);
        let format = time::format_description::parse_borrowed::<2>(
            "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT",
        )
        .unwrap();
        let delay = retry_after(&future.format(&format).unwrap()).unwrap();
        assert!((Duration::from_secs(118)..=Duration::from_secs(120)).contains(&delay));
        assert_eq!(retry_after("not a date or seconds"), None);
        assert_eq!(retry_after("-1"), None);
    }
}
