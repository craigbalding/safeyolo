//! Live subscriptions are independent of retained flow rows. Each receiver
//! buffers only its selected agent, sides and fields.
use super::{RequestInfo, Side, now};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use serde::Serialize;
use std::sync::{Arc, RwLock, Weak};
use tokio::sync::broadcast;
use zeroize::Zeroizing;

#[derive(Default)]
pub(crate) struct Followers(RwLock<Vec<Weak<Client>>>);

struct Client {
    agent: Option<String>,
    headers: bool,
    body: bool,
    sender: broadcast::Sender<Bytes>,
}

pub(crate) struct Subscription {
    _client: Arc<Client>,
    receiver: broadcast::Receiver<Bytes>,
}

impl Subscription {
    pub(crate) async fn next(&mut self) -> Result<Bytes, crate::Error> {
        match self.receiver.recv().await {
            Ok(bytes) => Ok(bytes),
            Err(broadcast::error::RecvError::Lagged(count)) => Ok(Bytes::from(
                serde_json::json!({"event":"gap","missed":count}).to_string(),
            )),
            Err(error) => Err(error.into()),
        }
    }
}

#[derive(Serialize)]
struct Record<'a> {
    timestamp: f64,
    id: &'a str,
    agent: Option<&'a str>,
    #[serde(flatten)]
    event: Event<'a>,
}

#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum Event<'a> {
    Request {
        method: &'a str,
        url: &'a str,
        host: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        headers: Option<&'a [(String, String)]>,
    },
    Response {
        status: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        headers: Option<&'a [(String, String)]>,
    },
    Body {
        side: &'static str,
        data_base64: &'a str,
    },
}

impl Client {
    fn send(&self, timestamp: f64, id: &str, agent: Option<&str>, event: Event<'_>) {
        let record = Record {
            timestamp,
            id,
            agent,
            event,
        };
        if let Ok(bytes) = serde_json::to_vec(&record) {
            let _ = self.sender.send(Bytes::from_owner(Zeroizing::new(bytes)));
        }
    }
}

impl Followers {
    pub(crate) fn subscribe(&self, query: &str) -> Option<Subscription> {
        let mut agent = None;
        let mut headers = false;
        let mut body = false;
        for pair in query.split('&').filter(|s| !s.is_empty()) {
            match pair {
                "headers=true" if !headers => headers = true,
                "body=true" if !body => body = true,
                _ if agent.is_none() => {
                    let name = percent_encoding::percent_decode_str(pair.strip_prefix("agent=")?)
                        .decode_utf8()
                        .ok()?;
                    if name.is_empty() {
                        return None;
                    }
                    agent = Some(name.into_owned());
                }
                _ => return None,
            }
        }
        let (sender, receiver) = broadcast::channel(64);
        let client = Arc::new(Client {
            agent,
            headers,
            body,
            sender,
        });
        let mut clients = self.0.write().unwrap_or_else(|e| e.into_inner());
        clients.retain(|entry| entry.strong_count() > 0);
        clients.push(Arc::downgrade(&client));
        Some(Subscription {
            _client: client,
            receiver,
        })
    }

    fn selected(&self, agent: Option<&str>, mut publish: impl FnMut(&Client)) {
        let clients = self.0.read().unwrap_or_else(|e| e.into_inner());
        for client in clients.iter().filter_map(Weak::upgrade) {
            if client.agent.is_none() || client.agent.as_deref() == agent {
                publish(&client);
            }
        }
    }

    pub(super) fn request(&self, info: &RequestInfo) {
        let agent = info.agent.as_deref();
        self.selected(agent, |client| {
            let uri = info.url.parse::<hyper::Uri>().ok();
            client.send(
                info.started,
                &info.id,
                agent,
                Event::Request {
                    method: &info.method,
                    url: &info.url,
                    host: uri.as_ref().and_then(hyper::Uri::host),
                    headers: client.headers.then_some(&info.headers),
                },
            );
        });
    }

    pub(super) fn response(
        &self,
        info: &RequestInfo,
        at: f64,
        status: u16,
        headers: &[(String, String)],
    ) {
        self.selected(info.agent.as_deref(), |client| {
            client.send(
                at,
                &info.id,
                info.agent.as_deref(),
                Event::Response {
                    status,
                    headers: client.headers.then_some(headers),
                },
            )
        });
    }

    pub(super) fn body(&self, agent: Option<&str>, id: &str, side: Side, data: &[u8]) {
        let observed = std::cell::LazyCell::new(now);
        self.selected(agent, |client| {
            if client.body {
                let side = match side {
                    Side::Request => "request",
                    Side::Response => "response",
                };
                for chunk in data.chunks(16 * 1024) {
                    let encoded = Zeroizing::new(STANDARD.encode(chunk));
                    client.send(
                        *observed,
                        id,
                        agent,
                        Event::Body {
                            side,
                            data_base64: &encoded,
                        },
                    );
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[tokio::test]
    async fn filters_before_buffering_and_reports_only_matching_losses() {
        let feed = Followers::default();
        let mut summary = feed.subscribe("agent=worker").unwrap();
        let mut payload = feed.subscribe("body=true").unwrap();
        let info = RequestInfo {
            agent: Some("worker".into()),
            id: "req-example".into(),
            method: "POST".into(),
            url: "https://example.test/".into(),
            headers: vec![("X-Fixture".into(), "value".into())],
            connection_id: "conn".into(),
            started: 1.0,
        };
        feed.request(&info);
        feed.body(Some("worker"), &info.id, Side::Request, &[255]);
        for _ in 0..70 {
            feed.body(Some("helper"), "other", Side::Response, b"private");
        }
        let event: Value = serde_json::from_slice(&summary.next().await.unwrap()).unwrap();
        assert_eq!(event["event"], "request");
        assert!(event.get("headers").is_none());
        assert!(matches!(
            summary.receiver.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
        let gap: Value = serde_json::from_slice(&payload.next().await.unwrap()).unwrap();
        assert_eq!(gap, serde_json::json!({"event":"gap","missed":8}));
        let body: Value = serde_json::from_slice(&payload.next().await.unwrap()).unwrap();
        assert_eq!(body["id"], "other");
        assert_eq!(body["side"], "response");
        assert!(feed.subscribe("agent=worker&agent=other").is_none());
    }
}
