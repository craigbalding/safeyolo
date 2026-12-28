//! HTTP handler injection and runtime operations used by the data plane.
use crate::{ConnectionIdentity, Error, RuntimeState, UpgradeTasks};
use hyper::{Request, Response, body::Incoming, client::conn::http1::SendRequest};
use std::{
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};
pub type Body = http_body_util::combinators::BoxBody<bytes::Bytes, Error>;
pub type RequestFuture =
    Pin<Box<dyn Future<Output = Result<Response<Body>, std::convert::Infallible>> + Send>>;
pub type ShutdownFuture<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum H1RequestForm {
    Origin,
    Absolute,
}
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct UpstreamKey {
    pub agent: Option<String>,
    pub run_id: Option<String>,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub selected_ip: Option<IpAddr>,
    pub provider: Option<String>,
}

#[derive(Clone, Copy, Debug)]
pub struct UpstreamKeyRef<'a> {
    pub agent: Option<&'a str>,
    pub run_id: Option<&'a str>,
    pub scheme: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub selected_ip: Option<IpAddr>,
    pub provider: Option<&'a str>,
}

impl UpstreamKeyRef<'_> {
    pub fn matches(&self, key: &UpstreamKey) -> bool {
        self.port == key.port
            && self.selected_ip == key.selected_ip
            && self.scheme == key.scheme
            && self.host == key.host
            && self.agent == key.agent.as_deref()
            && self.run_id == key.run_id.as_deref()
            && self.provider == key.provider.as_deref()
    }

    pub fn to_arc_key(self) -> std::sync::Arc<UpstreamKey> {
        std::sync::Arc::new(UpstreamKey {
            agent: self.agent.map(str::to_owned),
            run_id: self.run_id.map(str::to_owned),
            scheme: self.scheme.to_owned(),
            host: self.host.to_owned(),
            port: self.port,
            selected_ip: self.selected_ip,
            provider: self.provider.map(str::to_owned),
        })
    }
}

pub struct PooledConnection {
    pub sender: SendRequest<Body>,
    pub observation: crate::traffic_view::UpstreamConnectionObservation,
    pub h1_request_form: H1RequestForm,
    pub network: Option<crate::connection_events::Connection>,
    driver: tokio::task::AbortHandle,
    pub idle_since: Instant,
}

impl PooledConnection {
    pub fn new(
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

    pub fn is_usable(&self, now: Instant, timeout: Duration) -> bool {
        !self.sender.is_closed() && now.saturating_duration_since(self.idle_since) < timeout
    }
}

impl Drop for PooledConnection {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

/// Each runtime snapshot receives a fresh pool. Its driver owner spans reloads.
pub trait UpstreamPool: Send + Sync {
    fn checkout_ref<'a>(
        &'a self,
        key: &'a UpstreamKeyRef<'a>,
    ) -> Pin<Box<dyn Future<Output = Option<(Arc<UpstreamKey>, PooledConnection)>> + Send + 'a>>;
    fn put_arc(&self, key: Arc<UpstreamKey>, connection: PooledConnection);
    fn spawn_driver(
        &self,
        driver: Pin<Box<dyn Future<Output = ()> + Send>>,
    ) -> Result<tokio::task::AbortHandle, Error>;
    fn clear(&self);
    fn shutdown(&self) -> ShutdownFuture<'_>;
    fn idle_len(&self) -> usize;
}

/// Runtime selects the current handler for every request, including after reload.
pub trait HttpHandler: Send + Sync {
    fn after_reload(&self) -> Arc<dyn HttpHandler>;
    fn upstream_pool(&self) -> Arc<dyn UpstreamPool>;
    fn serve_request(
        &self,
        state: RuntimeState,
        identity: ConnectionIdentity,
        request: Request<Incoming>,
        upgrades: UpgradeTasks,
    ) -> RequestFuture;
}

pub fn serve_request(
    state: RuntimeState,
    identity: ConnectionIdentity,
    request: Request<Incoming>,
    upgrades: UpgradeTasks,
) -> RequestFuture {
    let handler = state
        .read()
        .expect("runtime read lock")
        .http_handler()
        .clone();
    handler.serve_request(state, identity, request, upgrades)
}

#[derive(Clone)]
pub struct CodexCredentials(crate::credentials::Vault);
impl CodexCredentials {
    pub(crate) fn new(vault: crate::credentials::Vault) -> Self {
        Self(vault)
    }
    pub fn bind_guard(
        snapshot: Option<&Self>,
        guard: crate::credential_guard::CredentialGuard,
    ) -> crate::credential_guard::CredentialGuard {
        guard.with_codex_vault(snapshot.map(|snapshot| snapshot.0.clone()))
    }
}

pub mod security_indicators {
    pub use crate::security_indicators::{
        ContentMetadata, Direction, Indicator, SourceEvidence, emit,
    };
}
pub mod tls_identity {
    pub use crate::tls_identity::{observe_client, observe_server};
}
pub mod websocket_relay {
    pub use crate::websocket_relay::{LiveSession, Session, relay};
}
