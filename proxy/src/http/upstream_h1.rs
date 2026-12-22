//! Scoped HTTP/1.1 upstream connection pool owned by one `Runtime` snapshot.
//!
//! Connections are never shared across reloads (a new `Runtime` owns a fresh
//! pool), agents, agent runs, providers, schemes, destinations, or pinned
//! target IPs. Upgrades (`WebSocket`, Docker stream) bypass pooling entirely.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

use hyper::client::conn::http1::SendRequest;

use super::{Body, H1RequestForm};

const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_IDLE_PER_KEY: usize = 8;
const MAX_IDLE_TOTAL: usize = 128;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct Key {
    pub(super) agent: Option<String>,
    pub(super) run_id: Option<String>,
    pub(super) scheme: String,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) selected_ip: Option<IpAddr>,
    pub(super) provider: Option<String>,
}

pub(super) struct PooledConnection {
    pub(super) sender: SendRequest<Body>,
    pub(super) observation: crate::traffic_view::UpstreamConnectionObservation,
    pub(super) h1_request_form: H1RequestForm,
    pub(super) network: Option<crate::connection_events::Connection>,
    driver: tokio::task::AbortHandle,
    idle_since: Instant,
}

impl PooledConnection {
    pub(super) fn new(
        sender: SendRequest<Body>,
        observation: crate::traffic_view::UpstreamConnectionObservation,
        h1_request_form: H1RequestForm,
        network: Option<crate::connection_events::Connection>,
        driver: tokio::task::AbortHandle,
    ) -> Self {
        Self {
            sender,
            observation,
            h1_request_form,
            network,
            driver,
            idle_since: Instant::now(),
        }
    }

    fn is_usable(&self, now: Instant) -> bool {
        !self.sender.is_closed() && now.saturating_duration_since(self.idle_since) < IDLE_TIMEOUT
    }
}

impl Drop for PooledConnection {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

#[derive(Default)]
struct State {
    idle: HashMap<Key, Vec<PooledConnection>>,
    total: usize,
}

impl State {
    fn prune_expired(&mut self, now: Instant) {
        let mut removed = 0usize;
        self.idle.retain(|_, entries| {
            let before = entries.len();
            entries.retain(|entry| entry.is_usable(now));
            removed += before - entries.len();
            !entries.is_empty()
        });
        self.total = self.total.saturating_sub(removed);
    }

    fn evict_oldest_one(&mut self) {
        let oldest = self
            .idle
            .iter()
            .filter_map(|(key, entries)| {
                entries.first().map(|entry| (entry.idle_since, key.clone()))
            })
            .min_by_key(|(since, _)| *since)
            .map(|(_, key)| key);
        if let Some(key) = oldest {
            if let Some(entries) = self.idle.get_mut(&key) {
                if !entries.is_empty() {
                    entries.remove(0);
                    self.total = self.total.saturating_sub(1);
                }
                if entries.is_empty() {
                    self.idle.remove(&key);
                }
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct Pool {
    state: Mutex<State>,
}

impl Pool {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Close and drop all idle pooled connections (called on proxy shutdown).
    pub(crate) fn clear(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.idle.clear();
        state.total = 0;
    }

    /// Checkout a ready, non-closed keep-alive connection for `key`.
    /// Stale or peer-closed connections are silently discarded.
    pub(super) async fn checkout(&self, key: &Key) -> Option<PooledConnection> {
        loop {
            let candidate = {
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let now = Instant::now();
                let mut removed = 0usize;
                let mut popped = None;
                let mut empty = false;
                if let Some(entries) = state.idle.get_mut(key) {
                    while let Some(entry) = entries.pop() {
                        removed += 1;
                        if entry.is_usable(now) {
                            popped = Some(entry);
                            break;
                        }
                    }
                    empty = entries.is_empty();
                }
                state.total = state.total.saturating_sub(removed);
                if empty {
                    state.idle.remove(key);
                }
                popped
            };
            let mut conn = candidate?;
            if conn.sender.ready().await.is_ok() && !conn.sender.is_closed() {
                return Some(conn);
            }
            // Peer closed the idle connection; drop it and check the next candidate.
        }
    }

    pub(super) fn put(&self, key: Key, mut conn: PooledConnection) {
        if conn.sender.is_closed() {
            return;
        }
        conn.idle_since = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.prune_expired(conn.idle_since);
        if state.total >= MAX_IDLE_TOTAL {
            state.evict_oldest_one();
        }
        let evicted = {
            let entries = state.idle.entry(key).or_default();
            let evicted = if entries.len() >= MAX_IDLE_PER_KEY {
                entries.remove(0);
                1
            } else {
                0
            };
            entries.push(conn);
            evicted
        };
        state.total = state.total + 1 - evicted;
    }

    #[cfg(test)]
    pub(super) fn idle_len(&self) -> usize {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).total
    }
}

/// Held by an active HTTP/1.1 request/response. Returns the connection to the
/// pool only when the caller explicitly confirms clean protocol completion.
pub(super) struct ReturnGuard {
    pool: std::sync::Arc<Pool>,
    key: Key,
    conn: Option<PooledConnection>,
}

impl ReturnGuard {
    pub(super) fn new(pool: std::sync::Arc<Pool>, key: Key, conn: PooledConnection) -> Self {
        Self {
            pool,
            key,
            conn: Some(conn),
        }
    }

    pub(super) fn sender_mut(&mut self) -> &mut SendRequest<Body> {
        &mut self.conn.as_mut().expect("active H1 connection").sender
    }

    pub(super) fn return_if_reusable(&mut self, reusable: bool) {
        if let Some(conn) = self.conn.take()
            && reusable
            && !conn.sender.is_closed()
        {
            self.pool.put(self.key.clone(), conn);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper_util::rt::TokioIo;

    async fn make_pair() -> (PooledConnection, tokio::io::DuplexStream) {
        let (client, server) = tokio::io::duplex(4096);
        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client))
            .await
            .unwrap();
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        })
        .abort_handle();
        let obs = crate::traffic_view::UpstreamConnectionObservation::new(
            "upstream-test".into(),
            crate::traffic_view::UpstreamRoute::Direct,
            None,
        );
        (
            PooledConnection::new(sender, obs, H1RequestForm::Origin, None, driver),
            server,
        )
    }

    fn key(agent: Option<&str>, run_id: Option<&str>, host: &str) -> Key {
        Key {
            agent: agent.map(str::to_owned),
            run_id: run_id.map(str::to_owned),
            scheme: "https".into(),
            host: host.into(),
            port: 443,
            selected_ip: None,
            provider: None,
        }
    }

    #[tokio::test]
    async fn pool_isolates_agents_runs_and_hosts_and_returns_only_when_reusable() {
        let pool = std::sync::Arc::new(Pool::new());
        let (conn, _server) = make_pair().await;
        let k_alice_r1 = key(Some("alice"), Some("run-1"), "api.example.invalid");
        let mut guard = ReturnGuard::new(pool.clone(), k_alice_r1.clone(), conn);
        guard.return_if_reusable(true);
        assert_eq!(pool.idle_len(), 1);

        // Different agent, run, or host must never receive alice/run-1's socket.
        assert!(
            pool.checkout(&key(Some("bob"), Some("run-1"), "api.example.invalid"))
                .await
                .is_none()
        );
        assert!(
            pool.checkout(&key(Some("alice"), Some("run-2"), "api.example.invalid"))
                .await
                .is_none()
        );
        assert!(
            pool.checkout(&key(Some("alice"), Some("run-1"), "other.example.invalid"))
                .await
                .is_none()
        );
        assert_eq!(pool.idle_len(), 1);

        // Same key checks out the healthy socket.
        let checked_out = pool.checkout(&k_alice_r1).await;
        assert!(checked_out.is_some());
        assert_eq!(pool.idle_len(), 0);

        // Non-reusable return drops the socket without pooling it.
        let mut guard = ReturnGuard::new(pool.clone(), k_alice_r1, checked_out.unwrap());
        guard.return_if_reusable(false);
        assert_eq!(pool.idle_len(), 0);
    }
}
