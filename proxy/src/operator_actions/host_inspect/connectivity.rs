use std::net::IpAddr;

pub(super) fn valid_host(host: &str) -> bool {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return usable(ip);
    }
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

fn usable(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    !ip.is_unspecified() && !ip.is_multicast() && !matches!(ip, IpAddr::V4(ip) if ip.is_broadcast())
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::operator_actions::service_triage::linux::command;
    use serde_json::{Value, json};
    use std::{net::SocketAddr, time::Duration};
    use tokio::{
        io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
        net::TcpStream,
    };

    async fn tls(
        host: &str,
        stream: TcpStream,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, &'static str> {
        let config = tokio::task::spawn_blocking(|| {
            crate::tls_client::client_tls(None).map_err(|_| "Host TLS trust unavailable")
        })
        .await
        .map_err(|_| "Host TLS trust unavailable")??;
        let name = rustls::pki_types::ServerName::try_from(host.to_owned())
            .map_err(|_| "Invalid TLS peer name")?;
        tokio_rustls::TlsConnector::from(config)
            .connect(name, stream)
            .await
            .map_err(|_| "TLS handshake or peer verification failed")
    }

    async fn head(
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
        authority: &str,
        path: &str,
    ) -> Result<u16, &'static str> {
        let request =
            format!("HEAD {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|_| "HTTP request failed")?;
        let mut line = Vec::new();
        BufReader::new(stream.take(1024))
            .read_until(b'\n', &mut line)
            .await
            .map_err(|_| "HTTP response unavailable")?;
        let line = std::str::from_utf8(&line)
            .ok()
            .and_then(|line| line.strip_suffix("\r\n"))
            .ok_or("Invalid HTTP status line")?;
        let mut parts = line.split(' ');
        if !matches!(parts.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
            return Err("Invalid HTTP status line");
        }
        parts
            .next()
            .filter(|code| code.len() == 3 && code.bytes().all(|c| c.is_ascii_digit()))
            .and_then(|code| code.parse().ok())
            .filter(|code| (100..=599).contains(code))
            .ok_or("Invalid HTTP status code")
    }

    pub(in crate::operator_actions::host_inspect) async fn observe(
        host: &str,
        port: Option<u16>,
        path: Option<&str>,
        https: bool,
        view: &str,
    ) -> Result<Value, &'static str> {
        tokio::time::timeout(Duration::from_secs(8), async {
            let mut addresses = Vec::new();
            if let Ok(ip) = host.parse::<IpAddr>() {
                addresses.push(ip.to_canonical());
            } else {
                for address in tokio::net::lookup_host((host,0)).await.map_err(|_| "Host resolution failed")? {
                    let ip = address.ip().to_canonical();
                    if usable(ip) && !addresses.contains(&ip) {
                        addresses.push(ip);
                        if addresses.len() == 8 { break; }
                    }
                }
            }
            let ip = *addresses.first().ok_or("No usable destination address")?;
            if view == "connectivity_resolve" {
                return Ok(json!({"destination":host,"addresses":addresses}));
            }
            let numeric = ip.to_string();
            if view == "connectivity_route" {
                let output = command("/usr/sbin/ip",&["-j","route","get",&numeric]).await?;
                let rows: Vec<Value> = serde_json::from_str(&output).map_err(|_| "Route observation unavailable")?;
                let row = rows.first().ok_or("No route found")?;
                let source = row["prefsrc"].as_str().or_else(||row["src"].as_str()).and_then(|src|src.parse::<IpAddr>().ok());
                return Ok(json!({"address":ip,"source_address":source,"interface":row["dev"].as_str()}));
            }
            if view == "connectivity_ping" {
                command("/usr/bin/ping",&["-n","-c","1","-W","2","--",&numeric]).await?;
                return Ok(json!({"address":ip,"reply":true}));
            }
            let port = port.ok_or("Approved port unavailable")?;
            let address = SocketAddr::new(ip,port);
            let mut stream = TcpStream::connect(address).await.map_err(|_| "TCP connection failed")?;
            match view {
                "connectivity_tcp" => Ok(json!({"peer":address,"connected":true})),
                "connectivity_tls" | "posture_certificate" => {
                    let stream = tls(host,stream).await?;
                    let chain = stream.get_ref().1.peer_certificates().ok_or("Peer certificate unavailable")?;
                    let certificate = crate::tls_identity::certificate(chain).ok_or("Peer certificate unavailable")?;
                    Ok(json!({"peer":address,"verified":true,"expires_at":certificate.not_after}))
                }
                "connectivity_http" => {
                    let authority = match host.parse::<IpAddr>() {
                        Ok(IpAddr::V6(_)) => format!("[{host}]:{port}"),
                        _ => format!("{host}:{port}"),
                    };
                    let path = path.ok_or("Approved HTTP path unavailable")?;
                    let status = if https {
                        head(&mut tls(host,stream).await?, &authority,path).await?
                    } else {
                        head(&mut stream,&authority,path).await?
                    };
                    Ok(json!({"peer":address,"status":status,"redirect":(300..400).contains(&status)}))
                }
                _ => Err("Invalid connectivity view"),
            }
        }).await.map_err(|_| "Connectivity check timed out")?
    }

    pub(in crate::operator_actions::host_inspect) async fn service_account(
        unit: &str,
    ) -> Result<Value, &'static str> {
        let output = command(
            "/usr/bin/systemctl",
            &[
                "--system",
                "--no-pager",
                "--no-ask-password",
                "show",
                "--property=Id,LoadState,User,DynamicUser,MainPID",
                "--",
                unit,
            ],
        )
        .await?;
        let fields: std::collections::BTreeMap<_, _> = output
            .lines()
            .filter_map(|line| line.split_once('='))
            .collect();
        if fields.get("Id") != Some(&unit) || fields.get("LoadState") != Some(&"loaded") {
            return Err("Select the exact loaded systemd service name");
        }
        let pid = fields
            .get("MainPID")
            .and_then(|value| value.parse::<u32>().ok())
            .filter(|pid| *pid != 0);
        let dynamic = fields.get("DynamicUser") == Some(&"yes");
        let account = fields
            .get("User")
            .copied()
            .filter(|value| !value.is_empty())
            .or_else(|| (!dynamic).then_some("root"));
        Ok(
            json!({"unit":unit,"configured_account":account,"dynamic_account":dynamic,"main_pid":pid}),
        )
    }
}

#[cfg(target_os = "linux")]
pub(super) use linux::{observe, service_account};
