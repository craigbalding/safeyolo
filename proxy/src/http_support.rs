//! HTTP handler injection and runtime operations used by the data plane.
use crate::{ConnectionIdentity, Error, Runtime, RuntimeState, UpgradeTasks};
use hyper::{Request, Response, body::Incoming};
use std::{future::Future, pin::Pin, sync::Arc};
pub type Body = http_body_util::combinators::BoxBody<bytes::Bytes, Error>;
pub type RequestFuture =
    Pin<Box<dyn Future<Output = Result<Response<Body>, std::convert::Infallible>> + Send>>;
pub type ShutdownFuture<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
/// Runtime selects the current handler for every request, including after reload.
pub trait HttpHandler: std::any::Any + Send + Sync {
    fn after_reload(&self) -> Arc<dyn HttpHandler>;
    fn clear(&self);
    fn shutdown(&self) -> ShutdownFuture<'_>;
    fn serve_request(
        &self,
        runtime: Arc<Runtime>,
        state: RuntimeState,
        identity: ConnectionIdentity,
        request: Request<Incoming>,
        upgrades: UpgradeTasks,
    ) -> RequestFuture;
}

pub async fn serve_request(
    state: RuntimeState,
    identity: ConnectionIdentity,
    request: Request<Incoming>,
    upgrades: UpgradeTasks,
) -> Result<Response<Body>, std::convert::Infallible> {
    let runtime = state.read().expect("runtime read lock").clone();
    runtime
        .http_handler()
        .serve_request(runtime.clone(), state, identity, request, upgrades)
        .await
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
