//! Native operator and Helper transports. Caller credentials stay distinct.

use std::{io::Write, os::unix::fs::PermissionsExt, path::Path, time::Duration};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::{Error, native_config};

use safeyolo_coord_client::agent_http::*;
pub(crate) use safeyolo_coord_client::agent_http::{ApiError, RestStatusError, https_json};
pub use safeyolo_coord_client::agent_http::{helper, helper_timeout, send_json};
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
        let socket = tokio::net::UnixStream::connect(socket).await?;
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
    let mut temporary = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o666))
        .tempfile_in(parent)?;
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
