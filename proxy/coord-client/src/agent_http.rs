//! Native operator and Helper transports. Caller credentials stay distinct.

use std::{path::Path, time::Duration};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, Response, body::Incoming};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::Error;

pub const TIMEOUT: Duration = Duration::from_secs(5);

#[path = "agent_http_attempt.rs"]
mod attempt;
#[path = "agent_http_diagnostics.rs"]
mod diagnostics;
pub use diagnostics::{ApiError, tool_failure};

pub struct JsonReply {
    pub status: u16,
    pub value: Value,
    pub request_id: Option<String>,
    pub details_limited: bool,
}

pub struct ApiResponseHead {
    pub status: hyper::StatusCode,
    pub request_id: Option<String>,
    pub correlation: &'static str,
    pub blocked_by: Option<String>,
    pub retry_after: Option<String>,
}

pub struct ReplyLimits {
    pub timeout: Duration,
    pub bytes: usize,
}

pub struct Connection(pub tokio::task::JoinHandle<Result<(), hyper::Error>>);
impl Drop for Connection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub struct Json(pub Value);
impl Drop for Json {
    fn drop(&mut self) {
        safeyolo_python_json::wipe_json(&mut self.0);
    }
}

pub async fn send<IO>(
    socket: IO,
    host: &str,
    path: &str,
    token: &str,
    method: Method,
    body: Value,
) -> Result<(Response<Incoming>, Connection), Error>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    send_with_attempt(socket, host, path, token, method, body, None).await
}

async fn send_with_attempt<IO>(
    socket: IO,
    host: &str,
    path: &str,
    token: &str,
    method: Method,
    mut body: Value,
    attempt: Option<&attempt::Attempt>,
) -> Result<(Response<Incoming>, Connection), Error>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let bytes = if method == Method::GET && body.is_null() {
        Ok(Vec::new())
    } else {
        serde_json::to_vec(&body)
    };
    safeyolo_python_json::wipe_json(&mut body);
    let bytes = Zeroizing::new(bytes?);
    let (mut client, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(socket)).await?;
    let driver = Connection(tokio::spawn(connection));
    let mut request = Request::builder();
    if let Some(a) = attempt {
        request = request.header("x-safeyolo-attempt-id", &a.id);
    }
    let request = request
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

pub async fn json(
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
        .filter(|value| crate::request_ids::valid_request_id(value))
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

pub async fn send_reply<IO>(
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
pub struct RestStatusError {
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
pub async fn https_json(
    url: &str,
    token: &str,
    method: Method,
    body: Value,
) -> Result<Value, Error> {
    https_json_from(url, token, method, body, HttpsRoute::default()).await
}

/// A native agent adapter uses the same attributed listener as its Agent API
/// client. It requires that proxy route and never falls back to direct egress.
pub async fn gateway_json(socket: Option<&Path>, url: &str, token: &str) -> Result<Value, Error> {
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
    let parent_tls = crate::client_tls::client_tls(ca.as_deref().map(Path::new))?;
    let tls = parent_tls.clone();
    let timeout = Duration::from_secs(15);
    tokio::time::timeout(timeout, async {
        let proxy = ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"]
            .into_iter()
            .find_map(|key| std::env::var(key).ok().filter(|v| !v.is_empty()));
        let proxy_stream: Option<(BoxStream, Option<Zeroizing<String>>)> =
            if let Some(socket) = route.proxy_socket {
                Some((
                    Box::new(tokio::net::UnixStream::connect(socket).await?),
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
                let stream: BoxStream = if encrypted {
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
        let socket: BoxStream = if let Some((mut stream, credentials)) = proxy_stream {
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
    let attempt = attempt::Attempt::local(&method, path);
    let response = async {
        let stream = connect_helper(socket).await?;
        let stream = match &attempt {
            Some(a) => a.connected(stream),
            None => stream,
        };
        let target = if socket.is_some() {
            path.to_owned()
        } else {
            format!("http://{host}{path}")
        };
        let deadline = tokio::time::sleep(timeout).deadline();
        let (response, _connection) = tokio::time::timeout_at(
            deadline,
            send_with_attempt(
                stream,
                host,
                &target,
                token.trim(),
                method,
                body,
                attempt.as_ref(),
            ),
        )
        .await??;
        json(response, deadline, token.trim(), max_success_bytes).await
    }
    .await;
    match (response, attempt) {
        (Err(mut error), Some(a)) => {
            if let Some(api) = error.downcast_mut::<ApiError>() {
                api.attempt_id = Some(a.id);
                Err(error)
            } else {
                Err(a.failure(error))
            }
        }
        (result, _) => result,
    }
}

async fn connect_helper(socket: Option<&Path>) -> Result<BoxStream, Error> {
    if let Some(socket) = socket {
        return Ok(Box::new(
            tokio::time::timeout(TIMEOUT, tokio::net::UnixStream::connect(socket)).await??,
        ));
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
    Ok(Box::new(stream))
}

trait Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Stream for T {}
type BoxStream = Box<dyn Stream>;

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
