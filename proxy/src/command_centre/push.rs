//! Optional host-owned FCM sender. Push carries a wake-up, while approval
//! contents and decisions remain on the authenticated Admin connection.
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{net::TcpStream, sync::watch};
use zeroize::Zeroizing;

use crate::{Error, RuntimeState};

const SETTINGS: &str = "commander-firebase.json";
const CREDENTIAL: &str = "commander-fcm-service-account.json";
const DEVICE: &str = "commander-android-device.json";
const DELIVERED: &str = "commander-push-delivered";
const STATUS: &str = "commander-push-status.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    project_id: String,
    application_id: String,
    api_key: String,
    sender_id: String,
}

#[derive(Deserialize)]
struct ServiceAccount {
    client_email: String,
    private_key: String,
    project_id: String,
}

fn settings(data: &Path) -> Result<Settings, Error> {
    let value: Settings = serde_json::from_slice(&std::fs::read(data.join(SETTINGS))?)?;
    if value.project_id.is_empty()
        || !value
            .project_id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        || value.api_key.is_empty()
        || value.application_id.is_empty()
        || value.sender_id.is_empty()
        || !value.sender_id.bytes().all(|c| c.is_ascii_digit())
    {
        return Err("Invalid public Firebase configuration.".into());
    }
    Ok(value)
}

fn device(data: &Path) -> Result<Zeroizing<String>, Error> {
    let source = Zeroizing::new(std::fs::read_to_string(data.join(DEVICE))?);
    Ok(Zeroizing::new(serde_json::from_str::<String>(&source)?))
}

pub(crate) fn configuration(data: &Path) -> Result<Value, Error> {
    let config = settings(data)?;
    let status: Value = std::fs::read(data.join(STATUS))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(Value::Null);
    Ok(json!({
        "project_id":config.project_id, "application_id":config.application_id,
        "api_key":config.api_key,"sender_id":config.sender_id,
        "paired":device(data).is_ok(),"last_delivery":status
    }))
}

fn valid_registration(token: &str) -> bool {
    (20..=4096).contains(&token.len())
        && token
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_:.".contains(&c))
}

pub(crate) async fn device_operation(
    data: &Path,
    instance: &str,
    session: &str,
    operation: &str,
    body: &Value,
) -> Result<Value, Error> {
    match operation {
        "configuration" => {
            let mut view = configuration(data)?;
            view["paired"] = json!(super::devices::registration(data, session)?.is_some());
            Ok(view)
        }
        "pair" => {
            settings(data)?;
            let token = body["registration_token"]
                .as_str()
                .filter(|s| valid_registration(s))
                .ok_or("Invalid FCM registration token.")?;
            super::devices::set_registration(data, session, Some(token))?;
            Ok(json!({"paired":true}))
        }
        "unpair" => {
            super::devices::set_registration(data, session, None)?;
            Ok(json!({"paired":false}))
        }
        "test" => {
            let token =
                super::devices::registration(data, session)?.ok_or("Enable alerts first.")?;
            send_to(data, instance, "test", &token).await?;
            Ok(json!({"status":"accepted_by_fcm"}))
        }
        _ => Err("Invalid Commander alert operation.".into()),
    }
}

pub(crate) fn pair(data: &Path, token: &str) -> Result<(), Error> {
    settings(data)?;
    if !valid_registration(token) {
        return Err("Invalid FCM registration token.".into());
    }
    let encoded = Zeroizing::new(serde_json::to_string(token)?);
    crate::coord_supervisor::atomic_write(&data.join(DEVICE), encoded.as_bytes(), 0o600)
}

pub(crate) fn unpair(data: &Path, token: &str) -> Result<(), Error> {
    if let Ok(current) = device(data) {
        if current.as_str() != token {
            return Err("This phone is not the instance’s paired Android device.".into());
        }
    }
    match std::fs::remove_file(data.join(DEVICE)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

async fn post(
    host: &'static str,
    path: &str,
    media: &str,
    body: Bytes,
    bearer: Option<&str>,
) -> Result<Value, Error> {
    tokio::time::timeout(Duration::from_secs(8), async {
        let config = crate::http::client_tls(None)?;
        let socket = TcpStream::connect((host, 443)).await?;
        let socket = tokio_rustls::TlsConnector::from(config)
            .connect(rustls::pki_types::ServerName::try_from(host)?, socket)
            .await?;
        let (mut client, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(socket)).await?;
        let transport = tokio::spawn(connection);
        let result = async {
            let mut request = Request::post(path)
                .header("host", host)
                .header("content-type", media)
                .header("content-length", body.len());
            if let Some(bearer) = bearer {
                request = request.header("authorization", format!("Bearer {bearer}"));
            }
            let response = client.send_request(request.body(Full::new(body))?).await?;
            let status = response.status();
            if status != StatusCode::OK {
                return Err(format!("Google returned HTTP {}.", status.as_u16()).into());
            }
            let bytes = Limited::new(response.into_body(), 16 * 1024)
                .collect()
                .await?
                .to_bytes();
            Ok(serde_json::from_slice(&bytes)?)
        }
        .await;
        transport.abort();
        result
    })
    .await
    .map_err(|_| "Firebase request timed out.")?
}

async fn access(data: &Path, config: &Settings) -> Result<Zeroizing<String>, Error> {
    let source = Zeroizing::new(std::fs::read_to_string(data.join(CREDENTIAL))?);
    let account: ServiceAccount =
        serde_json::from_str(&source).map_err(|_| "Invalid Firebase service account file.")?;
    if account.project_id != config.project_id {
        return Err("The Firebase sender belongs to another project.".into());
    }
    let pem = Zeroizing::new(account.private_key);
    let encoded = Zeroizing::new(
        pem.lines()
            .filter(|line| !line.starts_with("-----"))
            .collect::<String>(),
    );
    let key = Zeroizing::new(STANDARD.decode(encoded.as_bytes())?);
    let signer = RsaKeyPair::from_pkcs8(&key).map_err(|_| "Invalid Firebase RSA key.")?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let claims = json!({"iss":account.client_email,"scope":"https://www.googleapis.com/auth/firebase.messaging",
        "aud":"https://oauth2.googleapis.com/token","iat":now,"exp":now+300});
    let signed = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let mut signature = vec![0; signer.public().modulus_len()];
    signer
        .sign(
            &RSA_PKCS1_SHA256,
            &ring::rand::SystemRandom::new(),
            signed.as_bytes(),
            &mut signature,
        )
        .map_err(|_| "Firebase credential signing failed.")?;
    let assertion = format!("{}.{}", signed, URL_SAFE_NO_PAD.encode(signature));
    let body = format!(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={assertion}"
    );
    let result = post(
        "oauth2.googleapis.com",
        "/token",
        "application/x-www-form-urlencoded",
        Bytes::from(body),
        None,
    )
    .await?;
    Ok(Zeroizing::new(
        result["access_token"]
            .as_str()
            .ok_or("Google returned no access token.")?
            .to_owned(),
    ))
}

pub(crate) async fn send(data: &Path, instance: &str, kind: &str) -> Result<(), Error> {
    send_to(data, instance, kind, &device(data)?).await
}

async fn send_to(data: &Path, instance: &str, kind: &str, token: &str) -> Result<(), Error> {
    let config = settings(data)?;
    let bearer = access(data, &config).await?;
    let path = format!("/v1/projects/{}/messages:send", config.project_id);
    let body = json!({"message":{"token":token,"android":{"priority":"HIGH","ttl":"300s","collapse_key":kind},
        "data":{"kind":kind,"instance_id":instance}}});
    post(
        "fcm.googleapis.com",
        &path,
        "application/json",
        Bytes::from(body.to_string()),
        Some(&bearer),
    )
    .await?;
    Ok(())
}

pub(crate) fn data(state: &RuntimeState) -> Result<PathBuf, Error> {
    Ok(state
        .read()
        .map_err(|_| "SafeYOLO runtime unavailable")?
        .config
        .data_dir())
}

pub(crate) async fn run(state: RuntimeState, instance: String, mut stop: watch::Receiver<bool>) {
    let Ok(data) = data(&state) else { return };
    if !data.join(SETTINGS).is_file() {
        return;
    }
    let mut delivered = std::fs::read_to_string(data.join(DELIVERED)).unwrap_or_default();
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            _ = tokio::time::sleep(Duration::from_secs(5)) => {}
        }
        let mut registrations = super::devices::registrations(&data).unwrap_or_default();
        let legacy = state
            .read()
            .ok()
            .and_then(|runtime| {
                crate::command_centre::Host::from_config(&runtime.config)
                    .ok()
                    .flatten()
            })
            .is_none_or(|host| host.accepts_events_admin_token());
        if legacy {
            registrations.extend(device(&data));
        }
        if registrations.is_empty() {
            continue;
        }
        registrations.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        registrations.dedup_by(|a, b| a.as_str() == b.as_str());
        let token_digest = crate::policy::snapshot::source_revision(
            &registrations
                .iter()
                .map(|token| crate::policy::snapshot::source_revision(token))
                .collect::<Vec<_>>()
                .join(","),
        );
        let snapshot = state.clone();
        let fingerprint = tokio::task::spawn_blocking(move || {
            let runtime = snapshot.read().ok()?.clone();
            let policy = runtime.policy.as_ref()?;
            let mut ids = Vec::new();
            runtime
                .audit
                .approvals()
                .for_each_pending_view(&runtime.audit, policy, Some(&snapshot), |view| {
                    if let Some(id) = view["approval_id"].as_str() {
                        ids.push(id.to_owned());
                    }
                })
                .ok()?;
            if ids.is_empty() {
                return None;
            }
            ids.sort_unstable();
            Some(crate::policy::snapshot::source_revision(&format!(
                "{token_digest}:{}",
                ids.join(",")
            )))
        })
        .await
        .ok()
        .flatten();
        let Some(fingerprint) = fingerprint else {
            continue;
        };
        if fingerprint == delivered {
            continue;
        }
        let result = tokio::select! {
            _ = stop.changed() => break,
            result = async {
                for token in &registrations {
                    send_to(&data, &instance, "approvals", token).await?;
                }
                Ok::<(), Error>(())
            } => result,
        };
        let status = if result.is_ok() {
            if crate::coord_supervisor::atomic_write(
                &data.join(DELIVERED),
                fingerprint.as_bytes(),
                0o600,
            )
            .is_ok()
            {
                delivered = fingerprint;
            }
            "accepted_by_fcm"
        } else {
            "send_failed"
        };
        let record = json!({"status":status,"at":time::OffsetDateTime::now_utc().unix_timestamp(),
            "detail":result.as_ref().err().map(|error| error.to_string())});
        let _ = crate::coord_supervisor::atomic_write(
            &data.join(STATUS),
            record.to_string().as_bytes(),
            0o600,
        );
        if result.is_err() {
            tokio::select! {
                _ = stop.changed() => break,
                _ = tokio::time::sleep(Duration::from_secs(30)) => {}
            }
        }
    }
}

pub(crate) async fn security_alerts(
    data: PathBuf,
    instance: String,
    feed: std::sync::Arc<crate::operator_events::Feed>,
    mut stop: watch::Receiver<bool>,
) {
    if !data.join(SETTINGS).is_file() {
        return;
    }
    let mut subscription = feed.subscribe();
    let mut last = None::<tokio::time::Instant>;
    loop {
        let frame = tokio::select! {
            _ = stop.changed() => break,
            frame = subscription.next() => match frame {
                Ok(frame) => frame,
                Err(_) => {
                    subscription = feed.subscribe();
                    continue;
                }
            },
        };
        let Ok(frame) = serde_json::from_slice::<Value>(&frame) else {
            continue;
        };
        if frame["kind"] != "security"
            || !matches!(frame["severity"].as_str(), Some("high" | "critical"))
            || frame["approval"]["required"] == true
            || last.is_some_and(|last| last.elapsed() < Duration::from_secs(60))
        {
            continue;
        }
        let registrations = super::devices::registrations(&data).unwrap_or_default();
        if registrations.is_empty() {
            continue;
        }
        last = Some(tokio::time::Instant::now());
        for token in registrations {
            tokio::select! {
                _ = stop.changed() => return,
                _ = send_to(&data, &instance, "security_high", &token) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_pairing_status_omits_registration_and_sender_credentials() {
        let directory = tempfile::tempdir().unwrap();
        let data = directory.path();
        std::fs::write(data.join(SETTINGS), r#"{"project_id":"commander-test","application_id":"1:123:android:abc","api_key":"public-key","sender_id":"123"}"#).unwrap();
        std::fs::write(data.join(CREDENTIAL), "private-sender-fixture").unwrap();
        assert_eq!(configuration(data).unwrap()["paired"], false);
        assert!(pair(data, "bad registration").is_err());
        let registration = "private-registration-fixture-token";
        pair(data, registration).unwrap();
        let status = configuration(data).unwrap();
        assert_eq!(status["paired"], true);
        assert!(!status.to_string().contains(registration));
        assert!(!status.to_string().contains("private-sender-fixture"));
        assert!(unpair(data, "different-registration-token").is_err());
        unpair(data, registration).unwrap();
        assert_eq!(configuration(data).unwrap()["paired"], false);
    }
}
