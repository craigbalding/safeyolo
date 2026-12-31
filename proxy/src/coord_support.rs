//! Concrete coordination runtime port injected above `safeyolo-proxy-runtime`.
//!
//! `Runtime`, `Proxy`, `jobs::scheduled`, `signals::responses`,
//! `operator_events`, and `approvals::pending::delegation` invoke coordination
//! operations through [`CoordRuntimePort`] instead of compiling `agent_api` or
//! `peer_support` runtime handlers inside `safeyolo-proxy-runtime`.

use std::{any::Any, fmt, future::Future, path::Path, pin::Pin, sync::Arc};

use serde_json::{Value, json};

use crate::{Config, Error};

pub type CoordFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Structured delivery error for scheduled job Coord notifications so callers
/// can distinguish indeterminate publication (`unknown`) from definite failure.
#[derive(Debug)]
pub struct JobDeliveryError {
    pub message: String,
    pub unknown: bool,
}

impl JobDeliveryError {
    pub fn failed(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            unknown: false,
        }
    }

    pub fn unknown(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            unknown: true,
        }
    }
}

impl fmt::Display for JobDeliveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for JobDeliveryError {}

/// Runtime-scoped coordination operations provided by `safeyolo-coord-runtime`.
pub trait CoordRuntimePort: Any + Send + Sync {
    /// Downcast handle for higher-layer crates (`safeyolo-coord-runtime`,
    /// `safeyolo-admin-api`, `safeyolo-http-proxy`) to access the concrete
    /// `CoordClient` and diagnostic retention owner.
    fn as_any(&self) -> &(dyn Any + Send + Sync);

    /// Build the reloaded coordination handle while preserving the process-owned
    /// transport/namespace owner and retained diagnostic state.
    fn after_reload(&self, config: &Config) -> Arc<dyn CoordRuntimePort>;

    /// Bounded live Coord queue counters for resource diagnostics.
    fn resource_queues(&self) -> Value;

    /// Stable fingerprint of the operator's active Coord signal feed.
    fn operator_signal_fingerprint(&self) -> Result<[u8; 32], Error>;

    /// Best-effort private Coord notice for a delegated approval decision.
    fn send_approval_notice<'a>(
        &'a self,
        agent_name: &'a str,
        agent_id: &'a str,
        body: &'a str,
    ) -> CoordFuture<'a, Result<(), Error>>;

    /// Deliver a scheduled job result to an operator-configured Coord room.
    fn send_job_result<'a>(
        &'a self,
        config_path: &'a Path,
        room: &'a str,
        job_name: &'a str,
        body: &'a str,
    ) -> CoordFuture<'a, Result<Value, JobDeliveryError>>;

    /// Prepare a targeted signal notification envelope before recording attempt state.
    fn prepare_signal_message<'a>(
        &'a self,
        config_path: &'a Path,
        room: &'a str,
        body: &'a str,
        recipients: &'a [String],
    ) -> CoordFuture<'a, Result<Value, Error>>;

    /// Re-verify room and recipient authorization for a previously prepared signal envelope.
    fn authorize_prepared_signal<'a>(
        &'a self,
        config_path: &'a Path,
        room: &'a str,
        prepared: &'a Value,
    ) -> CoordFuture<'a, Result<(), Error>>;

    /// Reconcile a previously prepared signal envelope against retained room history.
    fn find_prepared_signal<'a>(
        &'a self,
        config_path: &'a Path,
        room: &'a str,
        prepared: &'a Value,
    ) -> CoordFuture<'a, Result<Option<u64>, Error>>;

    /// Publish an authorized prepared signal envelope to its Coord room.
    fn publish_prepared_signal<'a>(
        &'a self,
        config_path: &'a Path,
        room: &'a str,
        prepared: &'a Value,
    ) -> CoordFuture<'a, Result<Value, Error>>;

    /// Ordered shutdown of Coord transport and in-flight waits.
    fn shutdown(&self) -> CoordFuture<'_, ()>;
}

/// Validate a public lowercase identifier segment used in Coord federation and
/// capability labels.
pub fn public_name_part(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(byte))
}

/// Validate a durable SafeYOLO agent ID (`ag-...`).
pub fn valid_agent_id(value: &str) -> bool {
    safeyolo_host_executor::valid_agent_id(value)
}

/// No-op [`CoordRuntimePort`] for isolated runtime tests that do not exercise
/// Coord, Agent API, or Peer Support.
#[derive(Default)]
pub struct NoopCoordRuntimePort;

impl CoordRuntimePort for NoopCoordRuntimePort {
    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }

    fn after_reload(&self, _config: &Config) -> Arc<dyn CoordRuntimePort> {
        Arc::new(Self)
    }

    fn resource_queues(&self) -> Value {
        json!({})
    }

    fn operator_signal_fingerprint(&self) -> Result<[u8; 32], Error> {
        Err("coord runtime unavailable".into())
    }

    fn send_approval_notice<'a>(
        &'a self,
        _agent_name: &'a str,
        _agent_id: &'a str,
        _body: &'a str,
    ) -> CoordFuture<'a, Result<(), Error>> {
        Box::pin(async { Err("coord runtime unavailable".into()) })
    }

    fn send_job_result<'a>(
        &'a self,
        _config_path: &'a Path,
        _room: &'a str,
        _job_name: &'a str,
        _body: &'a str,
    ) -> CoordFuture<'a, Result<Value, JobDeliveryError>> {
        Box::pin(async { Err(JobDeliveryError::failed("coord runtime unavailable")) })
    }

    fn prepare_signal_message<'a>(
        &'a self,
        _config_path: &'a Path,
        _room: &'a str,
        _body: &'a str,
        _recipients: &'a [String],
    ) -> CoordFuture<'a, Result<Value, Error>> {
        Box::pin(async { Err("coord runtime unavailable".into()) })
    }

    fn authorize_prepared_signal<'a>(
        &'a self,
        _config_path: &'a Path,
        _room: &'a str,
        _prepared: &'a Value,
    ) -> CoordFuture<'a, Result<(), Error>> {
        Box::pin(async { Err("coord runtime unavailable".into()) })
    }

    fn find_prepared_signal<'a>(
        &'a self,
        _config_path: &'a Path,
        _room: &'a str,
        _prepared: &'a Value,
    ) -> CoordFuture<'a, Result<Option<u64>, Error>> {
        Box::pin(async { Err("coord runtime unavailable".into()) })
    }

    fn publish_prepared_signal<'a>(
        &'a self,
        _config_path: &'a Path,
        _room: &'a str,
        _prepared: &'a Value,
    ) -> CoordFuture<'a, Result<Value, Error>> {
        Box::pin(async { Err("coord runtime unavailable".into()) })
    }

    fn shutdown(&self) -> CoordFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// Construct a no-op [`CoordRuntimePort`].
pub fn noop_coord() -> Arc<dyn CoordRuntimePort> {
    Arc::new(NoopCoordRuntimePort)
}
