//! Authentication, response bodies and mutation ownership shared by the admin listener and router.

use crate::{
    policy::{BudgetStatsError, Policy},
    tasks::Registry,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::{
    Request, Response, StatusCode,
    body::Incoming,
    header::{self, HeaderMap},
};
use serde_json::{Value, json};
use std::{fmt, pin::Pin, sync::Arc};
use subtle::ConstantTimeEq;
use tokio::{
    sync::{Mutex as AsyncMutex, oneshot},
    task::JoinSet,
};
use zeroize::Zeroizing;

/// These errors terminate the connection without a fabricated HTTP response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    AuthenticationEncoding,
    NonObjectBody,
    BodyFraming,
    BodyRead,
    RegistryUnavailable,
    StatsReporting,
    TrafficReporting,
    ServiceMutation,
    ServiceRepresentation,
    BudgetReporting(BudgetStatsError),
    CircuitOperation(crate::circuits::ErrorKind),
    Audit(crate::audit::ErrorKind),
}

#[derive(Clone, Default)]
pub struct ServiceMutationOwner {
    state: Arc<AsyncMutex<ServiceMutationState>>,
}

#[derive(Default)]
struct ServiceMutationState {
    closing: bool,
    tasks: JoinSet<()>,
}

impl ServiceMutationOwner {
    /// Keep asynchronous mutations alive after their HTTP caller disconnects,
    /// without occupying the blocking pool while waiting for I/O or a lock.
    pub async fn spawn<T: Send + 'static>(
        &self,
        work: impl std::future::Future<Output = Result<T, Error>> + Send + 'static,
    ) -> Result<oneshot::Receiver<Result<T, Error>>, Error> {
        let (sender, receiver) = oneshot::channel();
        let mut state = self.state.lock().await;
        while state.tasks.try_join_next().is_some() {}
        if state.closing {
            return Err(Error::ServiceMutation);
        }
        state.tasks.spawn(async move {
            let _ = sender.send(work.await);
        });
        Ok(receiver)
    }

    /// Admit one blocking service mutation into the process owner. A caller
    /// may drop the receiver, but the owner retains and joins the work.
    pub async fn spawn_blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T, Error> + Send + 'static,
    ) -> Result<oneshot::Receiver<Result<T, Error>>, Error> {
        let (sender, receiver) = oneshot::channel();
        let mut state = self.state.lock().await;
        while state.tasks.try_join_next().is_some() {}
        if state.closing {
            return Err(Error::ServiceMutation);
        }
        state.tasks.spawn_blocking(move || {
            let _ = sender.send(work());
        });
        Ok(receiver)
    }

    /// Close admission before any process-owned mutation drain begins.
    pub async fn stop_admission(&self) {
        self.state.lock().await.closing = true;
    }

    /// Join every admitted mutation, including work whose request was
    /// canceled, before the process shuts down its audit writer.
    pub async fn drain(&self) {
        let mut state = self.state.lock().await;
        while let Some(result) = state.tasks.join_next().await {
            if let Err(error) = result {
                eprintln!("service mutation owner failed: {error}");
            }
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str(match self {
            Self::AuthenticationEncoding => "Operator authentication encoding failed",
            Self::NonObjectBody => "Operator request body is not an object",
            Self::BodyFraming => "Operator request framing failed",
            Self::BodyRead => "Operator request body read failed",
            Self::RegistryUnavailable => "Task registry unavailable",
            Self::StatsReporting => "Operator stats task failed",
            Self::TrafficReporting => "Operator traffic read failed",
            Self::ServiceMutation => "Operator service policy update failed",
            Self::ServiceRepresentation => "Operator service value is not representable",
            Self::BudgetReporting(_) => "Operator budget report unavailable",
            Self::CircuitOperation(_) => "Operator circuit operation failed",
            Self::Audit(_) => "Operator audit submission failed",
        })
    }
}

impl std::error::Error for Error {}

pub type AdminBody = BoxBody<Bytes, Error>;

pub fn authenticate(headers: &HeaderMap, expected: &str) -> Result<bool, Error> {
    if expected.is_empty() {
        return Ok(false);
    }
    // BaseHTTPRequestHandler's HTTPMessage.get selects the first occurrence.
    // This differs from the agent proxy facade's combined Authorization value.
    let Some(provided) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "))
    else {
        return Ok(false);
    };
    if !provided.is_ascii() || !expected.is_ascii() {
        return Err(Error::AuthenticationEncoding);
    }
    Ok(bool::from(provided.ct_eq(expected.as_bytes())))
}

/// Accepted writer and request attribution copied into the service worker.
pub struct ServiceAudit<'a> {
    pub writer: &'a std::sync::Arc<crate::audit::Writer>,
    pub client_ip: &'a str,
    pub target: &'a str,
    pub mutation_owner: &'a ServiceMutationOwner,
    pub gateway_store: Option<&'a crate::grants::Store>,
}

/// Borrowed owners from one accepted runtime snapshot. Disk policy updates
/// persist configuration; the existing runtime watcher owns later activation.
pub struct OperatorContext<'a> {
    pub tasks: &'a Registry,
    pub policy: Option<&'a Arc<Policy>>,
    pub circuits: Option<&'a crate::circuits::CircuitBreaker>,
    pub stats:
        Option<&'a (dyn Fn(bool) -> tokio::task::JoinHandle<crate::circuits::CircuitValue> + Sync)>,
    pub view: Option<&'a std::sync::Arc<crate::traffic_view::TrafficView>>,
    pub policy_path: Option<&'a std::path::Path>,
    pub instance_id: Option<&'a str>,
    pub command_centre: Option<&'a crate::command_centre::Host>,
    pub operator_modes: Option<&'a crate::OperatorModes>,
    pub agent_activity: Option<&'a std::sync::Arc<crate::agent_activity::AgentActivity>>,
    pub listeners: &'a [crate::AgentListener],
    pub audit: Option<&'a std::sync::Arc<crate::audit::Writer>>,
    pub client_ip: Option<&'a str>,
    pub passthrough: Option<&'a std::sync::RwLock<crate::tunnels::Passthrough>>,
    pub service_audit: Option<ServiceAudit<'a>>,
    /// The listener supplies the outer state so task activation can publish a
    /// complete Runtime generation. Unit callers without it retain the raw
    /// registration-only behavior.
    pub task_state: Option<&'a crate::RuntimeState>,
    /// Listener shutdown signal so blocking Admin API waits cancel cleanly.
    pub shutdown: Option<tokio::sync::watch::Receiver<bool>>,
}

/// The listener passes one accepted runtime snapshot to the upper-layer router.
pub type AdminRouter = for<'a> fn(
    Request<Incoming>,
    &'a str,
    OperatorContext<'a>,
) -> Pin<
    Box<dyn std::future::Future<Output = Result<Response<AdminBody>, Error>> + Send + 'a>,
>;

pub(crate) fn response(status: StatusCode, mut value: Value) -> Response<AdminBody> {
    let body = Zeroizing::new(crate::python_json::encode_indented(&value).into_bytes());
    crate::credentials::wipe_json(&mut value);
    let length = body.len();
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, length)
        .body(
            Full::new(Bytes::from_owner(body))
                .map_err(|never| match never {})
                .boxed(),
        )
        .expect("fixed operator response fields")
}

/// The listener and router use the same canonical authentication event.
pub fn authentication_failure(client_ip: &str, target: &str) -> crate::audit::Event {
    use crate::{
        audit::{Event, Kind, Severity},
        network_guard::sanitize,
    };
    let mut event = Event::new(
        "admin.auth_failure",
        Kind::Admin,
        Severity::High,
        format!(
            "Auth failure from {} on {}",
            sanitize(client_ip),
            sanitize(target)
        ),
    );
    event.addon = Some("admin-api".into());
    event.details =
        json!({"client_ip":client_ip,"path":target,"reason":"invalid_or_missing_token"}).into();
    event
}

#[doc(hidden)]
pub fn unauthorized(
    writer: &crate::audit::Writer,
    client_ip: &str,
    target: &str,
) -> Result<Response<AdminBody>, Error> {
    writer
        .emit(authentication_failure(client_ip, target))
        .map_err(|error| Error::Audit(error.kind()))?;
    Ok(response(
        StatusCode::UNAUTHORIZED,
        json!({
            "error":"Unauthorized", "message":"Missing or invalid Bearer token",
            "hint":"Add header: Authorization: Bearer <token>"
        }),
    ))
}

pub(crate) fn event_not_found() -> Response<AdminBody> {
    response(StatusCode::NOT_FOUND, json!({"error":"not found"}))
}
