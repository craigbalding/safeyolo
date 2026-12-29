//! Scoped HTTP/1.1 upstream connection pool owned by one `Runtime` snapshot.
//!
//! Connections are never shared across reloads (a new `Runtime` owns a fresh
//! pool), agents, agent runs, providers, schemes, destinations, pinned target
//! IPs, or gateway loopback routes. WebSocket and Docker upgrades bypass pooling.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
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
    pub(super) gateway_loopback: bool,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct KeyRef<'a> {
    pub(super) agent: Option<&'a str>,
    pub(super) run_id: Option<&'a str>,
    pub(super) scheme: &'a str,
    pub(super) host: &'a str,
    pub(super) port: u16,
    pub(super) selected_ip: Option<IpAddr>,
    pub(super) provider: Option<&'a str>,
    pub(super) gateway_loopback: bool,
}

impl KeyRef<'_> {
    pub(super) fn matches(&self, key: &Key) -> bool {
        self.port == key.port
            && self.selected_ip == key.selected_ip
            && self.scheme == key.scheme
            && self.host == key.host
            && self.agent == key.agent.as_deref()
            && self.run_id == key.run_id.as_deref()
            && self.provider == key.provider.as_deref()
            && self.gateway_loopback == key.gateway_loopback
    }

    pub(super) fn to_arc_key(self) -> std::sync::Arc<Key> {
        std::sync::Arc::new(Key {
            agent: self.agent.map(str::to_owned),
            run_id: self.run_id.map(str::to_owned),
            scheme: self.scheme.to_owned(),
            host: self.host.to_owned(),
            port: self.port,
            selected_ip: self.selected_ip,
            provider: self.provider.map(str::to_owned),
            gateway_loopback: self.gateway_loopback,
        })
    }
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
    idle: HashMap<std::sync::Arc<Key>, Vec<PooledConnection>>,
    total: usize,
}

#[derive(Default)]
struct Drivers {
    closed: bool,
    tasks: tokio::task::JoinSet<()>,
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
        if let Some(key) = oldest
            && let Some(entries) = self.idle.get_mut(&key)
        {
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

#[derive(Default)]
pub(crate) struct Pool {
    state: Mutex<State>,
    drivers: Arc<Mutex<Drivers>>,
}

impl Pool {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Reload keeps idle sockets isolated while retaining every driver in the
    /// process shutdown barrier, including drivers from old runtime snapshots.
    pub(crate) fn after_reload(previous: &Self) -> Self {
        Self {
            state: Mutex::default(),
            drivers: previous.drivers.clone(),
        }
    }

    pub(super) fn spawn_driver(
        &self,
        driver: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<tokio::task::AbortHandle, super::Error> {
        let mut drivers = self.drivers.lock().unwrap_or_else(|e| e.into_inner());
        if drivers.closed {
            return Err("upstream HTTP/1 pool is shutting down".into());
        }
        while drivers.tasks.try_join_next().is_some() {}
        Ok(drivers.tasks.spawn(driver))
    }

    pub(crate) async fn shutdown(&self) {
        self.clear();
        {
            let mut drivers = self.drivers.lock().unwrap_or_else(|e| e.into_inner());
            drivers.closed = true;
            drivers.tasks.abort_all();
        }
        // Join completion follows destruction of the future and observed
        // socket. ConnectionEnd::drop therefore submits before audit shutdown.
        while std::future::poll_fn(|cx| {
            self.drivers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .tasks
                .poll_join_next(cx)
        })
        .await
        .is_some()
        {}
    }

    /// Close and drop all idle pooled connections (called on proxy shutdown).
    pub(crate) fn clear(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.idle.clear();
        state.total = 0;
    }

    /// Zero-allocation checkout by borrowed `KeyRef`, returning the existing
    /// `Arc<Key>` alongside the connection so returning it to the pool never
    /// clones key strings.
    pub(super) async fn checkout_ref(
        &self,
        key: &KeyRef<'_>,
    ) -> Option<(std::sync::Arc<Key>, PooledConnection)> {
        loop {
            let candidate = {
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let now = Instant::now();
                let mut removed = 0usize;
                let mut popped = None;
                let mut empty_key = None;
                if let Some((stored_key, entries)) =
                    state.idle.iter_mut().find(|(k, _)| key.matches(k))
                {
                    let arc_key = stored_key.clone();
                    while let Some(entry) = entries.pop() {
                        removed += 1;
                        if entry.is_usable(now) {
                            popped = Some((arc_key.clone(), entry));
                            break;
                        }
                    }
                    if entries.is_empty() {
                        empty_key = Some(arc_key);
                    }
                }
                state.total = state.total.saturating_sub(removed);
                if let Some(k) = empty_key {
                    state.idle.remove(&k);
                }
                popped
            };
            let (arc_key, mut conn) = candidate?;
            if conn.sender.ready().await.is_ok() && !conn.sender.is_closed() {
                return Some((arc_key, conn));
            }
            // Peer closed the idle connection; drop it and check the next candidate.
        }
    }

    #[cfg(test)]
    pub(super) async fn checkout(&self, key: &Key) -> Option<PooledConnection> {
        let key_ref = KeyRef {
            agent: key.agent.as_deref(),
            run_id: key.run_id.as_deref(),
            scheme: &key.scheme,
            host: &key.host,
            port: key.port,
            selected_ip: key.selected_ip,
            provider: key.provider.as_deref(),
            gateway_loopback: key.gateway_loopback,
        };
        self.checkout_ref(&key_ref).await.map(|(_, conn)| conn)
    }

    pub(super) fn put_arc(&self, key: std::sync::Arc<Key>, mut conn: PooledConnection) {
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
    key: Option<std::sync::Arc<Key>>,
    conn: Option<PooledConnection>,
}

impl ReturnGuard {
    pub(super) fn new(
        pool: std::sync::Arc<Pool>,
        key: std::sync::Arc<Key>,
        conn: PooledConnection,
    ) -> Self {
        Self {
            pool,
            key: Some(key),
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
            && let Some(key) = self.key.take()
        {
            self.pool.put_arc(key, conn);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper_util::rt::TokioIo;

    async fn make_pair(pool: &Pool) -> (PooledConnection, tokio::io::DuplexStream) {
        let (client, server) = tokio::io::duplex(4096);
        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client))
            .await
            .unwrap();
        let driver = pool
            .spawn_driver(async move {
                let _ = conn.await;
            })
            .unwrap();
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
            gateway_loopback: false,
        }
    }

    #[tokio::test]
    async fn pool_keeps_gateway_loopback_connections_in_their_route() {
        let pool = Pool::new();
        let other_route = key(Some("alice"), Some("run-1"), "fixture.invalid");
        let gateway_route = Key {
            gateway_loopback: true,
            ..other_route.clone()
        };

        for (admitted, other) in [
            (&other_route, &gateway_route),
            (&gateway_route, &other_route),
        ] {
            let (connection, _server) = make_pair(&pool).await;
            pool.put_arc(Arc::new(admitted.clone()), connection);
            assert!(pool.checkout(other).await.is_none());
            assert!(pool.checkout(admitted).await.is_some());
        }
    }

    #[tokio::test]
    async fn pool_isolates_agents_runs_and_hosts_and_returns_only_when_reusable() {
        let pool = std::sync::Arc::new(Pool::new());
        let (conn, _server) = make_pair(&pool).await;
        let k_alice_r1 = key(Some("alice"), Some("run-1"), "api.example.invalid");
        let mut guard =
            ReturnGuard::new(pool.clone(), std::sync::Arc::new(k_alice_r1.clone()), conn);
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
        let mut guard = ReturnGuard::new(
            pool.clone(),
            std::sync::Arc::new(k_alice_r1),
            checked_out.unwrap(),
        );
        guard.return_if_reusable(false);
        assert_eq!(pool.idle_len(), 0);
    }

    #[tokio::test]
    async fn shutdown_joins_prior_runtime_drivers_and_connections_returned_during_drain() {
        struct Closed(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Closed {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::Release);
            }
        }
        let old = Arc::new(Pool::new());
        let current = Pool::after_reload(&old);
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let close = Closed(closed.clone());
        let (started, ready) = tokio::sync::oneshot::channel();
        old.spawn_driver(async move {
            let _close = close;
            started.send(()).unwrap();
            std::future::pending::<()>().await;
        })
        .unwrap();
        ready.await.unwrap();
        let (conn, _server) = make_pair(&old).await;
        let mut returning = ReturnGuard::new(
            old.clone(),
            std::sync::Arc::new(key(Some("alice"), None, "origin.invalid")),
            conn,
        );
        current.clear();
        returning.return_if_reusable(true);
        assert_eq!(old.idle_len(), 1);
        current.shutdown().await;
        assert!(
            closed.load(std::sync::atomic::Ordering::Acquire),
            "shutdown must await future destructors"
        );
        assert!(
            old.spawn_driver(std::future::pending()).is_err(),
            "retained runtimes cannot start a driver after shutdown"
        );
        assert!(
            old.checkout(&key(Some("alice"), None, "origin.invalid"))
                .await
                .is_none()
        );
    }
}
