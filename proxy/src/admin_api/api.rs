//! Authenticated operator operations on the management listener.
//!
//! The caller owns loopback binding, startup token loading, and transport
//! framing. The process owner retains admitted service mutation execution and
//! its audit attempt through shutdown. This facade neither activates tasks nor
//! accepts an agent identity. Other management routes remain unimplemented.

use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Body, Frame},
    header::{self, HeaderMap},
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use safeyolo_proxy::policy::Policy;
use safeyolo_proxy::tasks::{self, Registry};

pub use safeyolo_proxy::admin_support::{
    AdminBody, Error, OperatorContext, ServiceAudit, ServiceMutationOwner, authenticate,
};

#[path = "approvals.rs"]
mod approvals;
#[path = "audit_events.rs"]
mod audit_events;
#[cfg(feature = "coord-runtime")]
#[path = "coord_signals.rs"]
mod coord_signals;
#[cfg(feature = "coord-runtime")]
#[path = "coord_work_wait.rs"]
mod coord_work_wait;
#[path = "expiring_access.rs"]
mod expiring_access;
#[path = "gateway.rs"]
mod gateway;
#[path = "services.rs"]
mod services;
#[cfg(feature = "coord-runtime")]
#[path = "support.rs"]
mod support;
#[path = "traffic.rs"]
mod traffic;

/// The caller supplies peer/path audit metadata. Reset retains only the selected
/// resource for authorized structured evidence; its owner wipes it on drop.
pub enum Audit {
    AuthenticationFailed,
    BudgetsReset(BudgetResetAudit),
    CircuitReset(CircuitResetAudit),
    TrafficScopeUpdated(TrafficScopeAudit),
    ServiceAuthorized(services::Authorization),
    ServiceRevoked(services::Revocation),
    TaskUpdated {
        task_id: String,
        permission_count: usize,
    },
    TaskCleared {
        task_id: String,
    },
    PolicyMutation(PolicyMutationAudit),
    PolicyActivated,
    #[cfg_attr(not(feature = "host-lifecycle"), allow(dead_code))]
    DesktopPresented(DesktopPresentationAudit),
    DesktopPresentationFailed(DesktopPresentationFailureAudit),
    ModeChanged {
        addon: String,
        mode: String,
        client_ip: String,
    },
}

/// Structured intent for one committed operator policy mutation. The details
/// are retained only until the canonical audit writer accepts the event.
pub struct PolicyMutationAudit {
    pub(super) event: &'static str,
    pub(super) summary: String,
    pub(super) details: Value,
}

#[cfg_attr(not(feature = "host-lifecycle"), allow(dead_code))]
pub struct DesktopPresentationAudit {
    pub(super) agent_id: String,
    pub(super) agent: String,
    pub(super) url: String,
    pub(super) reused: bool,
    pub(super) approval_request_id: Option<String>,
}

pub struct DesktopPresentationFailureAudit {
    pub(super) agent_id: String,
    pub(super) status: u16,
    pub(super) reason: &'static str,
    pub(super) approval_request_id: Option<String>,
}

impl Drop for PolicyMutationAudit {
    fn drop(&mut self) {
        safeyolo_proxy::credentials::wipe_json(&mut self.details);
    }
}

/// The raw scope request is retained only for its canonical audit event.
pub struct TrafficScopeAudit {
    fields: Value,
}

impl Drop for TrafficScopeAudit {
    fn drop(&mut self) {
        safeyolo_proxy::credentials::wipe_json(&mut self.fields);
    }
}

/// A committed reset; evidence failure does not roll it back. No Debug or
/// Serialize implementation can accidentally reveal the selected resource.
pub struct BudgetResetAudit {
    resource: Value,
}

impl BudgetResetAudit {
    pub fn resource(&self) -> &Value {
        &self.resource
    }

    pub fn resets_all(&self) -> bool {
        !truthy(&self.resource)
    }

    pub fn safe_resource(&self) -> String {
        let text = match &self.resource {
            value if !truthy(value) => return "all".into(),
            Value::String(value) => return safeyolo_proxy::network_guard::sanitize(value),
            Value::Bool(true) => "True".into(),
            // The shared renderer preserves Python float and arbitrary integer
            // presentation. Python str(infinity) differs from JSON's spelling.
            Value::Number(_) => {
                safeyolo_proxy::python_json::encode(&self.resource).replace("Infinity", "inf")
            }
            _ => unreachable!("successful reset accepts only truthy scalars"),
        };
        safeyolo_proxy::network_guard::sanitize(&Zeroizing::new(text))
    }
}

impl Drop for BudgetResetAudit {
    fn drop(&mut self) {
        safeyolo_proxy::credentials::wipe_json(&mut self.resource);
    }
}

/// A committed exact-key reset. The original scalar is needed for the source
/// response and audit; it is wiped when ownership ends and cannot be logged via
/// Debug or Serialize. Non-string hashable keys never match string state keys.
pub struct CircuitResetAudit {
    host: Value,
}

impl CircuitResetAudit {
    pub fn host(&self) -> &Value {
        &self.host
    }

    fn safe_host(&self) -> String {
        let text = Zeroizing::new(match &self.host {
            Value::String(value) => value.clone(),
            Value::Bool(true) => "True".into(),
            Value::Number(_) => safeyolo_proxy::python_json::encode(&self.host)
                .replace("Infinity", "inf")
                .replace("NaN", "nan"),
            _ => unreachable!("only truthy hashable host keys commit"),
        });
        safeyolo_proxy::network_guard::sanitize(&text)
    }
}

impl Drop for CircuitResetAudit {
    fn drop(&mut self) {
        safeyolo_proxy::credentials::wipe_json(&mut self.host);
    }
}

/// Diagnostics cannot print the authorized raw response accidentally.
///
/// ```compile_fail
/// use safeyolo_admin_api::Outcome;
/// fn cannot_log(outcome: &Outcome) { println!("{outcome:?}"); }
/// ```
pub struct Outcome {
    response: Response<AdminBody>,
    audit: Option<Audit>,
}

/// A bounded private export stream. The worker owns the source snapshot and
/// stops when the receiver is dropped; body errors abort the HTTP response
/// instead of claiming a complete artifact.
struct ExportBody {
    receiver: Mutex<tokio::sync::mpsc::Receiver<ExportEvent>>,
    terminal: bool,
}

enum ExportEvent {
    Chunk(Frame<Bytes>),
    Complete,
    Error(Error),
}

impl Body for ExportBody {
    type Data = Bytes;
    type Error = Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        if this.terminal {
            return Poll::Ready(None);
        }
        let event = {
            let mut receiver = this
                .receiver
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Pin::new(&mut *receiver).poll_recv(cx)
        };
        match event {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(ExportEvent::Chunk(frame))) => Poll::Ready(Some(Ok(frame))),
            Poll::Ready(Some(ExportEvent::Complete)) => {
                this.terminal = true;
                Poll::Ready(None)
            }
            Poll::Ready(Some(ExportEvent::Error(error))) => {
                this.terminal = true;
                Poll::Ready(Some(Err(error)))
            }
            // A producer panic, cancellation, or other abandonment closes the
            // channel without Complete. Treat that as truncation.
            Poll::Ready(None) => {
                this.terminal = true;
                Poll::Ready(Some(Err(Error::TrafficReporting)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.terminal
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::SizeHint::default()
    }
}

impl Outcome {
    pub fn status(&self) -> StatusCode {
        self.response.status()
    }
    #[cfg_attr(not(feature = "coord-runtime"), allow(dead_code))]
    pub fn headers(&self) -> &HeaderMap {
        self.response.headers()
    }
    pub fn audit(&self) -> Option<&Audit> {
        self.audit.as_ref()
    }

    /// Explicitly hand the authorized bytes to the management transport.
    /// The allocation is wiped after its final Bytes owner drops; HTTP and OS
    /// transport copies are outside that owner. Do not log the returned body.
    pub fn into_response(self) -> Response<AdminBody> {
        self.response
    }
}

struct Json(Value);
impl Drop for Json {
    fn drop(&mut self) {
        safeyolo_proxy::credentials::wipe_json(&mut self.0);
    }
}

fn encoded(status: StatusCode, content_type: &'static str, body: String, head: bool) -> Outcome {
    let body = Zeroizing::new(body.into_bytes());
    let length = body.len();
    let bytes = if head {
        Bytes::new()
    } else {
        Bytes::from_owner(body)
    };
    Outcome {
        response: Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, content_type)
            .header(header::CONTENT_LENGTH, length)
            .body(Full::new(bytes).map_err(|never| match never {}).boxed())
            .expect("fixed operator response fields"),
        audit: None,
    }
}

pub(super) fn export_response(plan: safeyolo_proxy::traffic_view::ExportPlan) -> Outcome {
    let format = plan.format().name();
    let (sender, receiver) = tokio::sync::mpsc::channel(2);
    tokio::task::spawn_blocking(move || {
        let mut plan = plan;
        loop {
            match plan.next_chunk() {
                Ok(Some(chunk)) => {
                    let bytes = Bytes::from_owner(chunk);
                    if sender
                        .blocking_send(ExportEvent::Chunk(Frame::data(bytes)))
                        .is_err()
                    {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = sender.blocking_send(ExportEvent::Complete);
                    break;
                }
                Err(_) => {
                    let _ = sender.blocking_send(ExportEvent::Error(Error::TrafficReporting));
                    break;
                }
            }
        }
    });
    let response = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"traffic.{}\"", format),
        )
        .body(
            ExportBody {
                receiver: Mutex::new(receiver),
                terminal: false,
            }
            .boxed(),
        )
        .expect("fixed export response fields");
    Outcome {
        response,
        audit: None,
    }
}

pub(super) fn response(status: StatusCode, value: Value) -> Outcome {
    let value = Json(value);
    encoded(
        status,
        "application/json",
        safeyolo_proxy::python_json::encode_indented(&value.0),
        false,
    )
}

fn unsupported(method: &Method) -> Outcome {
    // BaseHTTPRequestHandler.send_error escapes the method in its HTML body.
    let method_text = method
        .as_str()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let body = format!(
        "<!DOCTYPE HTML>\n<html lang=\"en\">\n    <head>\n        <meta charset=\"utf-8\">\n        <title>Error response</title>\n    </head>\n    <body>\n        <h1>Error response</h1>\n        <p>Error code: 501</p>\n        <p>Message: Unsupported method ('{method_text}').</p>\n        <p>Error code explanation: 501 - Server does not support this operation.</p>\n    </body>\n</html>\n"
    );
    let mut outcome = encoded(
        StatusCode::NOT_IMPLEMENTED,
        "text/html;charset=utf-8",
        body,
        method == Method::HEAD,
    );
    outcome.response.headers_mut().insert(
        header::CONNECTION,
        header::HeaderValue::from_static("close"),
    );
    outcome
}

fn path(uri: &hyper::Uri) -> &str {
    // BaseHTTPRequestHandler collapses leading slashes on origin-form request
    // targets before urlparse. An absolute target's path keeps its slashes.
    let path = uri.path();
    let path = if uri.scheme().is_none() && uri.authority().is_none() {
        let extra = path
            .bytes()
            .take_while(|byte| *byte == b'/')
            .count()
            .saturating_sub(1);
        &path[extra..]
    } else {
        path
    };
    // urlparse removes parameters only from the final path segment. It does
    // not decode percent escapes or remove a trailing slash from a task ID.
    // Absolute request targets use urllib.parse's existing uses_params table.
    // An unknown scheme keeps the semicolon in the path and therefore ID.
    if ![
        "", "ftp", "hdl", "prospero", "http", "imap", "https", "shttp", "rtsp", "rtsps", "rtspu",
        "sip", "sips", "mms", "sftp", "tel",
    ]
    .iter()
    .any(|scheme| uri.scheme_str().unwrap_or("").eq_ignore_ascii_case(scheme))
    {
        return path;
    }
    let segment = path.rfind('/').map_or(0, |index| index + 1);
    path[segment..]
        .find(';')
        .map_or(path, |index| &path[..segment + index])
}

fn command_centre_agent_response(value: Value) -> Outcome {
    if value.get("status_code").is_some() {
        let status = value
            .get("status_code")
            .and_then(Value::as_u64)
            .and_then(|code| u16::try_from(code).ok())
            .and_then(|code| StatusCode::from_u16(code).ok())
            .filter(|status| status.is_client_error() || status.is_server_error())
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        return response(status, value);
    }
    response(StatusCode::OK, value)
}

#[cfg(feature = "host-lifecycle")]
async fn command_centre_agents(
    host: &safeyolo_proxy::command_centre::Host,
    operation: &str,
    agent_id: Option<&str>,
) -> Result<Value, safeyolo_proxy::Error> {
    // Keep the large agent lifecycle future out of the nested instance
    // scopes. Polling an Admin start on a normal Tokio worker otherwise
    // overflows its stack in unoptimized builds.
    let lifecycle = Box::pin(safeyolo_host_lifecycle::host_lifecycle::operate(
        operation, agent_id,
    ));
    host.scope(lifecycle).await
}

#[cfg(not(feature = "host-lifecycle"))]
async fn command_centre_agents(
    _host: &safeyolo_proxy::command_centre::Host,
    _operation: &str,
    _agent_id: Option<&str>,
) -> Result<Value, safeyolo_proxy::Error> {
    Err("agent lifecycle unavailable".into())
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64() != Some(0.),
        Value::String(value) => !value.is_empty(),
        Value::Array(value) => !value.is_empty(),
        Value::Object(value) => !value.is_empty(),
    }
}

fn mode_document(modes: &safeyolo_proxy::OperatorModes) -> Value {
    let mut values = serde_json::Map::new();
    for addon in ["network-guard", "credential-guard", "pattern-scanner"] {
        let Some(options) = modes.options(addon) else {
            continue;
        };
        let any_blocking = options.iter().any(|(_, value)| *value);
        values.insert(
            addon.into(),
            Value::String(if any_blocking { "block" } else { "warn" }.into()),
        );
    }
    Value::Object(values)
}

fn operator_mode(modes: &safeyolo_proxy::OperatorModes, addon: &str) -> Option<Outcome> {
    let options = modes.options(addon)?;
    let mode = if options.iter().any(|(_, value)| *value) {
        "block"
    } else {
        "warn"
    };
    let options = options
        .into_iter()
        .map(|(name, value)| (name.to_owned(), Value::Bool(value)))
        .collect::<serde_json::Map<_, _>>();
    Some(response(
        StatusCode::OK,
        json!({"addon":addon,"mode":mode,"options":options}),
    ))
}

fn parse_mode(data: &Value) -> Option<&str> {
    data.as_object()
        .and_then(|object| object.get("mode"))
        .and_then(Value::as_str)
        .filter(|mode| matches!(*mode, "warn" | "block"))
}

fn mutation(event: &'static str, summary: impl Into<String>, details: Value) -> Audit {
    Audit::PolicyMutation(PolicyMutationAudit {
        event,
        summary: summary.into(),
        details,
    })
}

fn desktop_failure(
    agent_id: &str,
    status: StatusCode,
    reason: &'static str,
    message: &'static str,
    approval_request_id: Option<&str>,
) -> Outcome {
    let mut outcome = response(status, json!({"error":message}));
    outcome.audit = Some(Audit::DesktopPresentationFailed(
        DesktopPresentationFailureAudit {
            agent_id: agent_id.to_owned(),
            status: status.as_u16(),
            reason,
            approval_request_id: approval_request_id.map(str::to_owned),
        },
    ));
    outcome
}

fn require_policy_path(path: Option<&Path>) -> Result<&Path, Box<Outcome>> {
    path.ok_or_else(|| {
        Box::new(response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"policy path is unavailable"}),
        ))
    })
}

fn policy_error(error: impl std::fmt::Display) -> Outcome {
    // Policy parser diagnostics can contain authored values. Expose only the
    // stable operator-facing category; the canonical audit retains no input.
    let _ = error;
    response(StatusCode::BAD_REQUEST, json!({"error":"invalid policy"}))
}

fn credential_approval_error(error: safeyolo_proxy::Error) -> Outcome {
    use safeyolo_proxy::approvals::ErrorKind;

    let message = match error
        .downcast_ref::<safeyolo_proxy::approvals::ApprovalError>()
        .map(|error| error.kind)
    {
        Some(ErrorKind::Invalid | ErrorKind::Unsupported) => return policy_error(error),
        Some(ErrorKind::Activation) => "credential approval activation failed",
        Some(ErrorKind::Rollback) => "credential approval rollback failed",
        _ => "credential approval could not be saved or activated",
    };
    // Compiler and file errors can contain authored values. Keep the failure
    // category visible without returning policy or credential contents.
    response(
        StatusCode::SERVICE_UNAVAILABLE,
        json!({"status":"rejected", "error":message,
            "repair":"Run policy show to inspect saved and active state, then correct the cause before deciding again."}),
    )
}

async fn get_baseline(policy: Option<&Policy>, path: Option<&Path>) -> Outcome {
    let Some(policy) = policy else {
        return response(
            StatusCode::NOT_FOUND,
            json!({"error":"No baseline policy loaded"}),
        );
    };
    match policy.baseline() {
        Ok(Some(value)) => response(
            StatusCode::OK,
            json!({"baseline":value,"path":path.map(Path::display).map(|value| value.to_string())}),
        ),
        Ok(None) => response(
            StatusCode::NOT_FOUND,
            json!({"error":"No baseline policy loaded"}),
        ),
        Err(_) => response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error":"baseline response unavailable"}),
        ),
    }
}

enum ParsedBody {
    Absent,
    Value(Json),
    Terminal(Outcome),
}

async fn read_json<B: Body<Data = Bytes>>(request: Request<B>) -> Result<ParsedBody, Error> {
    let length = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .map(|value| {
            value
                .to_str()
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or(Error::BodyFraming)
        })
        .transpose()?
        .unwrap_or(0);
    if length == 0 {
        return Ok(ParsedBody::Absent);
    }
    let bytes = request
        .into_body()
        .collect()
        .await
        .map_err(|_| Error::BodyRead)?
        .to_bytes();
    let text = match std::str::from_utf8(&bytes) {
        Ok(text) => text,
        Err(error) => {
            return Ok(ParsedBody::Terminal(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"Malformed JSON in request body","detail":error.to_string()}),
            )));
        }
    };
    let data = match safeyolo_proxy::policy::parse_json(text, false) {
        Ok(value) => Json(value),
        Err(error) => {
            return Ok(ParsedBody::Terminal(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"Malformed JSON in request body","detail":error.to_string()}),
            )));
        }
    };
    Ok(ParsedBody::Value(data))
}

fn budget_report(policy: &Policy, now_ms: f64) -> Result<Outcome, Error> {
    policy
        .budget_stats(now_ms)
        .map(|value| response(StatusCode::OK, value))
        .map_err(Error::BudgetReporting)
}

async fn reset_budgets<B: Body<Data = Bytes>>(
    request: Request<B>,
    policy: &Policy,
) -> Result<Outcome, Error> {
    let mut data = match read_json(request).await? {
        ParsedBody::Terminal(outcome) => return Ok(outcome),
        ParsedBody::Absent => Json(Value::Null),
        ParsedBody::Value(data) => data,
    };
    let resource = if truthy(&data.0) {
        data.0
            .as_object_mut()
            .ok_or(Error::NonObjectBody)?
            .get_mut("resource")
            .map(Value::take)
            .unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    let audit = BudgetResetAudit { resource };
    if policy.reset_budgets(Some(audit.resource())).is_err() {
        return Ok(response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error":"Failed to reset budget counters"}),
        ));
    }
    let resource = if audit.resets_all() {
        Value::String("all".into())
    } else {
        audit.resource().clone()
    };
    let mut outcome = response(
        StatusCode::OK,
        json!({"status":"ok", "resource":resource, "reset_count":0}),
    );
    outcome.audit = Some(Audit::BudgetsReset(audit));
    Ok(outcome)
}

async fn reset_circuit<B: Body<Data = Bytes>>(
    request: Request<B>,
    circuits: Option<&safeyolo_proxy::circuits::CircuitBreaker>,
) -> Result<Outcome, Error> {
    let mut data = match read_json(request).await? {
        ParsedBody::Terminal(outcome) => return Ok(outcome),
        ParsedBody::Absent => Json(Value::Null),
        ParsedBody::Value(data) => data,
    };
    if !truthy(&data.0) {
        return Ok(response(
            StatusCode::BAD_REQUEST,
            json!({"error":"missing request body"}),
        ));
    }
    let host = data
        .0
        .as_object_mut()
        .ok_or(Error::NonObjectBody)?
        .get_mut("host")
        .map(Value::take)
        .unwrap_or(Value::Null);
    let audit = CircuitResetAudit { host };
    if !truthy(audit.host()) {
        return Ok(response(
            StatusCode::BAD_REQUEST,
            json!({"error":"missing 'host' field"}),
        ));
    }
    let Some(circuits) = circuits else {
        return Ok(response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"circuit breaker not available"}),
        ));
    };
    circuits
        .reset_json_key(audit.host())
        .map_err(|error| Error::CircuitOperation(error.kind()))?;
    let mut outcome = response(
        StatusCode::OK,
        json!({"status":"reset", "host":audit.host()}),
    );
    outcome.audit = Some(Audit::CircuitReset(audit));
    Ok(outcome)
}

/// HTTP framing is supplied by the listener. Unknown/negative/overflow lengths
/// rejected by Hyper are a separate transport compatibility difference.
/// Body parsing occurs only after method, authentication, route and empty-ID
/// checks. Startup token bytes are borrowed and never copied into an outcome.
#[cfg_attr(not(feature = "coord-runtime"), allow(dead_code))]
pub async fn respond<B>(
    request: Request<B>,
    expected_token: &str,
    registry: &Registry,
    policy: Option<&Arc<Policy>>,
) -> Result<Outcome, Error>
where
    B: Body<Data = Bytes>,
{
    respond_with_circuits(request, expected_token, registry, policy, None).await
}

pub async fn respond_with_circuits<B>(
    request: Request<B>,
    expected_token: &str,
    registry: &Registry,
    policy: Option<&Arc<Policy>>,
    circuits: Option<&safeyolo_proxy::circuits::CircuitBreaker>,
) -> Result<Outcome, Error>
where
    B: Body<Data = Bytes>,
{
    respond_with_stats(request, expected_token, registry, policy, circuits, None).await
}

/// The runtime reports its installed addon counters only after authentication.
/// Existing standalone callers need not install a statistics provider.
pub async fn respond_with_stats<B>(
    request: Request<B>,
    expected_token: &str,
    registry: &Registry,
    policy: Option<&Arc<Policy>>,
    circuits: Option<&safeyolo_proxy::circuits::CircuitBreaker>,
    stats: Option<
        &(dyn Fn(bool) -> tokio::task::JoinHandle<safeyolo_proxy::circuits::CircuitValue> + Sync),
    >,
) -> Result<Outcome, Error>
where
    B: Body<Data = Bytes>,
{
    respond_with_view(
        request,
        expected_token,
        registry,
        policy,
        circuits,
        stats,
        None,
    )
    .await
}

/// The shared view uses the same operator authentication as other private reads.
pub(crate) async fn respond_with_view<B>(
    request: Request<B>,
    expected_token: &str,
    registry: &Registry,
    policy: Option<&Arc<Policy>>,
    circuits: Option<&safeyolo_proxy::circuits::CircuitBreaker>,
    stats: Option<
        &(dyn Fn(bool) -> tokio::task::JoinHandle<safeyolo_proxy::circuits::CircuitValue> + Sync),
    >,
    view: Option<&std::sync::Arc<safeyolo_proxy::traffic_view::TrafficView>>,
) -> Result<Outcome, Error>
where
    B: Body<Data = Bytes>,
{
    Box::pin(respond_with_context(
        request,
        expected_token,
        OperatorContext {
            tasks: registry,
            policy,
            circuits,
            stats,
            view,
            policy_path: None,
            instance_id: None,
            command_centre: None,
            operator_modes: None,
            agent_activity: None,
            listeners: &[],
            audit: None,
            client_ip: None,
            passthrough: None,
            service_audit: None,
            task_state: None,
            shutdown: None,
        },
    ))
    .await
}

pub async fn respond_with_context<B: Body<Data = Bytes>>(
    request: Request<B>,
    expected_token: &str,
    context: OperatorContext<'_>,
) -> Result<Outcome, Error> {
    let OperatorContext {
        tasks: registry,
        policy: policy_snapshot,
        circuits,
        stats,
        view,
        policy_path,
        instance_id,
        command_centre,
        operator_modes,
        agent_activity,
        listeners,
        audit,
        client_ip,
        passthrough,
        service_audit,
        task_state,
        shutdown,
    } = context;
    #[cfg(not(feature = "coord-runtime"))]
    let _ = shutdown;
    let policy = policy_snapshot.map(Arc::as_ref);
    let method = request.method();
    if !matches!(
        *method,
        Method::GET | Method::PUT | Method::POST | Method::DELETE
    ) {
        return Ok(unsupported(method));
    }
    let path = path(request.uri()).to_owned();
    if method == Method::GET && path == "/health" {
        return Ok(response(StatusCode::OK, json!({"status":"ok"})));
    }
    if !authenticate(request.headers(), expected_token)? {
        let mut outcome = response(
            StatusCode::UNAUTHORIZED,
            json!({
                "error":"Unauthorized", "message":"Missing or invalid Bearer token",
                "hint":"Add header: Authorization: Bearer <token>"
            }),
        );
        outcome.audit = Some(Audit::AuthenticationFailed);
        return Ok(outcome);
    }
    if policy.and_then(Policy::native_controls).is_some()
        && (path == "/modes"
            || path.starts_with("/plugins/")
            || path == "/admin/policy/host/bypass")
    {
        return Ok(response(
            StatusCode::NOT_FOUND,
            json!({"error":"endpoint not found; use policy apply for named controls and exceptions"}),
        ));
    }
    if path == "/admin/previews/open" && method == Method::POST {
        let selection = match read_json(request).await? {
            ParsedBody::Terminal(outcome) => return Ok(outcome),
            ParsedBody::Absent => {
                return Ok(response(
                    StatusCode::BAD_REQUEST,
                    json!({"error":"Select a share."}),
                ));
            }
            ParsedBody::Value(data) => data,
        };
        let id = selection.0["id"]
            .as_str()
            .filter(|id| id.starts_with("preview:"))
            .unwrap_or_default();
        #[cfg(feature = "host-lifecycle")]
        let result = {
            let open = safeyolo_host_lifecycle::desktop_present::open_existing(id);
            match command_centre {
                Some(host) => host.scope(open).await,
                None => open.await,
            }
        };
        #[cfg(not(feature = "host-lifecycle"))]
        let result: Option<Value> = {
            let _ = id;
            None
        };
        return Ok(match result {
            Some(value) => response(StatusCode::OK, value),
            None => response(
                StatusCode::CONFLICT,
                json!({"error":"This share ended or changed. Refresh active shares."}),
            ),
        });
    }
    if matches!(path.as_str(), "/admin/expiring-access" | "/admin/previews") {
        let operation =
            expiring_access::respond(request, task_state, audit, path == "/admin/previews");
        return match command_centre {
            Some(host) => host.scope(operation).await,
            None => operation.await,
        };
    }
    if method == Method::GET && path == "/admin/runtime-identity" {
        let Some(instance_id) = instance_id else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"schema_version":1,"state":"unknown","error":"runtime identity was not initialised"}),
            ));
        };
        return Ok(response(
            StatusCode::OK,
            json!({"schema_version":1,"state":"active","instance_id":instance_id}),
        ));
    }
    #[cfg(feature = "coord-runtime")]
    if method == Method::GET && path == "/admin/coord/diagnostics" {
        let client = task_state.and_then(|state| {
            state
                .read()
                .ok()
                .and_then(|runtime| safeyolo_coord_runtime::try_coord_client(&runtime).cloned())
        });
        return Ok(match client {
            Some(client) => match client.diagnostics().await {
                Ok(value) => response(StatusCode::OK, value),
                Err(_) => response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"availability":"unavailable"}),
                ),
            },
            None => response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"availability":"unavailable"}),
            ),
        });
    }
    #[cfg(feature = "coord-runtime")]
    if path == "/admin/coord/signals" || path.starts_with("/admin/coord/signals/") {
        return coord_signals::respond(request, &path, task_state).await;
    }
    #[cfg(feature = "coord-runtime")]
    if let Some(room) = path
        .strip_prefix("/admin/coord/rooms/")
        .and_then(|p| p.strip_suffix("/work/wait"))
        .filter(|r| !r.is_empty() && !r.contains('/'))
    {
        return Box::pin(coord_work_wait::respond(
            &request, room, task_state, shutdown,
        ))
        .await;
    }
    if let Some(room) = path
        .strip_prefix("/admin/coord/rooms/")
        .and_then(|p| p.strip_suffix("/work"))
        .filter(|r| !r.is_empty() && !r.contains('/'))
    {
        if method == Method::GET {
            let Some(state) = task_state else {
                return Ok(response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"error":"work runtime unavailable"}),
                ));
            };
            let query: std::collections::BTreeMap<_, _> = request
                .uri()
                .query()
                .unwrap_or("")
                .split('&')
                .filter_map(|field| field.split_once('='))
                .collect();
            let timeline = query.get("timeline") == Some(&"true");
            let applicability = query.get("applicability") == Some(&"true");
            let summaries = query.get("timeline_summaries") == Some(&"true");
            let report = query.get("factory_report") == Some(&"true");
            let batch = if let Some(ids) = query.get("timeline_ids") {
                let ids = services::decode_name(ids)?;
                match serde_json::from_str::<Vec<String>>(&ids) {
                    Ok(ids)
                        if !ids.is_empty()
                            && ids.len() <= 10
                            && ids.iter().all(|id| !id.is_empty() && id.len() <= 256) =>
                    {
                        Some(ids)
                    }
                    _ => {
                        return Ok(response(
                            StatusCode::BAD_REQUEST,
                            json!({"error":"expected 1..10 exact work IDs"}),
                        ));
                    }
                }
            } else {
                None
            };
            let after = services::decode_name(query.get("after").copied().unwrap_or(""))?;
            let limit = match query.get("limit").copied().unwrap_or("50").parse::<usize>() {
                Ok(limit) => limit,
                Err(_) => {
                    return Ok(response(
                        StatusCode::BAD_REQUEST,
                        json!({"error":"invalid timeline limit"}),
                    ));
                }
            };
            let id = query
                .get("work_id")
                .map(|encoded| services::decode_name(encoded))
                .transpose()?;
            if applicability && (id.is_none() || timeline || batch.is_some()) {
                return Ok(response(
                    StatusCode::BAD_REQUEST,
                    json!({"error":"applicability requires a single current work_id and excludes timeline views"}),
                ));
            }
            if timeline && id.is_none() {
                return Ok(response(
                    StatusCode::BAD_REQUEST,
                    json!({"error":"work_id query required"}),
                ));
            }
            let filter = query
                .get("state")
                .map(|encoded| services::decode_name(encoded))
                .transpose()?;
            let room = services::decode_name(room)?;
            let (root, policy) = {
                let active = state.read().map_err(|_| Error::ServiceMutation)?;
                (
                    active.config.native_config_dir.clone(),
                    active.policy.clone(),
                )
            };
            let Some(root) = root else {
                return Ok(response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"error":"work root unavailable"}),
                ));
            };
            let result = tokio::task::spawn_blocking(move || {
                let mut conn = safeyolo_proxy::coord_rooms::open(&root).map_err(|e| {
                    safeyolo_proxy::coord_rooms::work::WorkError(503, e.to_string())
                })?;
                if let Some(ids) = batch {
                    if !(1..=200).contains(&limit) || ids.len() * limit > 200 {
                        return Err(safeyolo_proxy::coord_rooms::work::WorkError(
                            400,
                            "expected at most 200 requested events across the batch".into(),
                        ));
                    }
                    let mut items = Vec::with_capacity(ids.len());
                    for id in ids {
                        let read = safeyolo_proxy::coord_rooms::work::timeline::read(
                            &mut conn,
                            &room,
                            safeyolo_proxy::coord_rooms::work::Actor::Operator,
                            &id,
                            safeyolo_coord_timeline::PageOptions {
                                after: "",
                                limit,
                                stale: false,
                            },
                            policy.as_deref(),
                        );
                        items.push(match read {
                            Ok(value) => json!({"work_id":id,"timeline":value}),
                            Err(error) => json!({"work_id":id,"status":error.0,"error":error.1}),
                        });
                    }
                    Ok(json!({"items":items}))
                } else if id.is_none() {
                    let mut page = safeyolo_proxy::coord_rooms::work::list(
                        &mut conn,
                        &room,
                        safeyolo_proxy::coord_rooms::work::Actor::Operator,
                        &after,
                        limit,
                        filter.as_deref(),
                    )?;
                    if report {
                        page["supports_timeline_batch"] = true.into();
                    }
                    if summaries {
                        for work in page["items"].as_array_mut().expect("work page") {
                            let id = work["work_id"].as_str().expect("canonical work ID");
                            if let Ok(summary) =
                                safeyolo_proxy::coord_rooms::work::timeline::list_summary(
                                    &mut conn,
                                    &room,
                                    id,
                                    policy.as_deref(),
                                )
                            {
                                work["timeline_summary"] = summary;
                            }
                        }
                    }
                    Ok(page)
                } else if applicability {
                    safeyolo_proxy::coord_rooms::work::assessment::read(
                        &mut conn,
                        &room,
                        safeyolo_proxy::coord_rooms::work::Actor::Operator,
                        id.as_deref().unwrap(),
                    )
                } else if timeline {
                    safeyolo_proxy::coord_rooms::work::timeline::read(
                        &mut conn,
                        &room,
                        safeyolo_proxy::coord_rooms::work::Actor::Operator,
                        id.as_deref().unwrap(),
                        safeyolo_coord_timeline::PageOptions {
                            after: &after,
                            limit,
                            stale: false,
                        },
                        policy.as_deref(),
                    )
                } else {
                    safeyolo_proxy::coord_rooms::work::read_with_policy(
                        &mut conn,
                        &room,
                        safeyolo_proxy::coord_rooms::work::Actor::Operator,
                        id.as_deref().unwrap(),
                        policy.as_deref(),
                    )
                }
            })
            .await;
            return Ok(match result {
                Ok(Ok(value)) => response(StatusCode::OK, value),
                Ok(Err(error)) => response(
                    StatusCode::from_u16(error.0).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                    json!({"error":error.1}),
                ),
                Err(_) => response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"error":"work read unavailable"}),
                ),
            });
        }
        if method != Method::POST {
            return Ok(unsupported(method));
        }
        let Some(state) = task_state else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"work runtime unavailable"}),
            ));
        };
        let room = services::decode_name(room)?;
        let mut body = match read_json(request).await? {
            ParsedBody::Value(mut body) => std::mem::take(&mut body.0),
            ParsedBody::Terminal(outcome) => return Ok(outcome),
            ParsedBody::Absent => {
                return Ok(response(
                    StatusCode::BAD_REQUEST,
                    json!({"error":"work mutation body required"}),
                ));
            }
        };
        let operation = body.as_object_mut().and_then(|b| b.remove("operation_id"));
        if operation.as_ref().is_some_and(|v| !v.is_string()) {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"operation_id must be a string"}),
            ));
        }
        let mutation =
            match serde_json::from_value::<safeyolo_proxy::coord_rooms::work::Mutation>(body) {
                Ok(mutation) => mutation,
                Err(error) => {
                    return Ok(response(
                        StatusCode::BAD_REQUEST,
                        json!({"error":error.to_string()}),
                    ));
                }
            };
        let Some(root) = state
            .read()
            .ok()
            .and_then(|r| r.config.native_config_dir.clone())
        else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"work instance root unavailable"}),
            ));
        };
        return Ok(
            match safeyolo_proxy::coord_rooms::work::automatic::mutate(
                state,
                &root,
                &room,
                safeyolo_proxy::coord_rooms::work::Actor::Operator,
                mutation,
                operation.as_ref().and_then(Value::as_str),
                None,
            )
            .await
            {
                Ok(value) => {
                    #[cfg(feature = "coord-runtime")]
                    if let Some(room_id) = value.pointer("/work/room_id").and_then(Value::as_str)
                        && let Ok(active) = state.read()
                        && let Some(client) = safeyolo_coord_runtime::try_coord_client(&active)
                    {
                        client.owner().notify_work_changed(room_id);
                    }
                    response(StatusCode::OK, value)
                }
                Err(error) => response(
                    StatusCode::from_u16(error.0).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                    json!({"error":error.1}),
                ),
            },
        );
    }
    #[cfg(feature = "coord-runtime")]
    if let Some(room) = path
        .strip_prefix("/admin/coord/rooms/")
        .and_then(|path| path.strip_suffix("/state"))
        .filter(|room| !room.is_empty() && !room.contains('/'))
    {
        if method != Method::GET {
            return Ok(unsupported(method));
        }
        let Some(state) = task_state else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"runtime is unavailable"}),
            ));
        };
        let room = services::decode_name(room)?;
        return Ok(
            match safeyolo_coord_runtime::agent_api::coord::operator_state(state, &room).await {
                Ok(value) => response(StatusCode::OK, value),
                Err(error) => response(
                    if error.unavailable {
                        StatusCode::SERVICE_UNAVAILABLE
                    } else {
                        StatusCode::NOT_FOUND
                    },
                    json!({"error":"room state unavailable or not accessible"}),
                ),
            },
        );
    }
    if *method == Method::POST && path == "/admin/credentials/refresh-host-task" {
        let Some(state) = task_state else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"runtime is unavailable"}),
            ));
        };
        let data = match read_json(request).await? {
            ParsedBody::Value(data) => data,
            _ => {
                return Ok(response(
                    StatusCode::BAD_REQUEST,
                    json!({"error":"host binding is required"}),
                ));
            }
        };
        let Some(binding) = data.0.get("binding").and_then(Value::as_str) else {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"host binding is required"}),
            ));
        };
        #[cfg(feature = "jobs-signals")]
        return Ok(
            match Box::pin(
                safeyolo_jobs_signals::host_execution::setup::refresh_task_credential(
                    state, binding,
                ),
            )
            .await
            {
                Ok(value) => response(StatusCode::OK, value),
                Err(error) => response(StatusCode::BAD_REQUEST, json!({"error":error.to_string()})),
            },
        );
        #[cfg(not(feature = "jobs-signals"))]
        {
            let _ = (state, binding);
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"host task credential refresh is unavailable"}),
            ));
        }
    }
    if *method == Method::GET && path == "/admin/credentials/provider" {
        let Some(state) = task_state else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"runtime is unavailable"}),
            ));
        };
        let executable = state
            .read()
            .map_err(|_| Error::ServiceMutation)?
            .config
            .native_settings
            .as_ref()
            .and_then(|settings| settings.onepassword_executable.clone());
        let readiness = safeyolo_proxy::credential_resolver::readiness(executable.as_deref()).await;
        return Ok(response(
            StatusCode::OK,
            json!({"provider":"onepassword", "readiness":readiness}),
        ));
    }
    if *method == Method::GET && path == "/admin/credentials/status" {
        let Some(state) = task_state else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"runtime is unavailable"}),
            ));
        };
        let runtime = state.read().map_err(|_| Error::ServiceMutation)?.clone();
        let storage = match runtime.credential_storage() {
            Ok(Some(safeyolo_proxy::credentials::Storage::Local)) => "local",
            Ok(Some(safeyolo_proxy::credentials::Storage::Passphrase)) => "passphrase",
            Ok(None) => "absent",
            Err(_) => "unavailable",
        };
        let mut credentials = Value::Null;
        let availability = match runtime.credential_metadata().await {
            Ok(metadata) => {
                credentials = json!(metadata);
                "available"
            }
            Err(safeyolo_proxy::credential_injection::VaultUnavailable::Locked) => "locked",
            Err(safeyolo_proxy::credential_injection::VaultUnavailable::Absent) => "absent",
            Err(safeyolo_proxy::credential_injection::VaultUnavailable::Unavailable) => {
                "unavailable"
            }
        };
        return Ok(response(
            StatusCode::OK,
            json!({"storage":storage,"availability":availability,"credentials":credentials,"provider_validity":"unknown"}),
        ));
    }
    if matches!(*method, Method::POST | Method::DELETE) && path == "/admin/credentials/unlock" {
        let Some(state) = task_state else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"runtime is unavailable"}),
            ));
        };
        let unlock = *method == Method::POST;
        let passphrase = if unlock {
            let data = match read_json(request).await? {
                ParsedBody::Value(data) => data,
                _ => {
                    return Ok(response(
                        StatusCode::BAD_REQUEST,
                        json!({"error":"unlock requires a passphrase"}),
                    ));
                }
            };
            let Some(passphrase) = data.0.get("passphrase").and_then(Value::as_str) else {
                return Ok(response(
                    StatusCode::BAD_REQUEST,
                    json!({"error":"unlock requires a passphrase"}),
                ));
            };
            Some(safeyolo_proxy::credentials::Secret::new(passphrase))
        } else {
            None
        };
        let runtime = state.read().map_err(|_| Error::ServiceMutation)?.clone();
        let result = tokio::task::spawn_blocking(move || match passphrase {
            Some(passphrase) => runtime.unlock_credentials(&passphrase),
            None => runtime.lock_credentials(),
        })
        .await
        .map_err(|_| Error::ServiceMutation)?;
        return Ok(match result {
            Ok(()) => response(
                StatusCode::OK,
                json!({"status":if unlock { "unlocked" } else { "locked" }}),
            ),
            Err(_) => response(
                StatusCode::BAD_REQUEST,
                json!({"error":"credential storage could not be unlocked or locked; check the selected store and passphrase"}),
            ),
        });
    }
    if method == Method::PUT && path == "/admin/proxy/ignore-hosts" {
        let Some(passthrough) = passthrough else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"passthrough configuration unavailable"}),
            ));
        };
        let data = match read_json(request).await? {
            ParsedBody::Terminal(outcome) => return Ok(outcome),
            ParsedBody::Absent => {
                return Ok(response(
                    StatusCode::BAD_REQUEST,
                    json!({"error":"missing request body"}),
                ));
            }
            ParsedBody::Value(data) => data,
        };
        let Some(values) = data.0.get("hosts").and_then(Value::as_array) else {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"hosts must be a list of HOST or HOST:PORT strings"}),
            ));
        };
        let mut hosts = Vec::with_capacity(values.len());
        for value in values {
            let Some(host) = value.as_str() else {
                return Ok(response(
                    StatusCode::BAD_REQUEST,
                    json!({"error":"hosts must be a list of HOST or HOST:PORT strings"}),
                ));
            };
            hosts.push(host.to_owned());
        }
        let normalized = match safeyolo_proxy::tunnels::Passthrough::normalize_hosts(&hosts) {
            Ok(normalized) => normalized,
            Err(_) => {
                return Ok(response(
                    StatusCode::BAD_REQUEST,
                    json!({"error":"invalid passthrough host"}),
                ));
            }
        };
        let replacement = match safeyolo_proxy::tunnels::Passthrough::new(
            &normalized,
            &std::env::var("SAFEYOLO_IGNORE_CIDRS").unwrap_or_default(),
        ) {
            Ok(replacement) => replacement,
            Err(_) => {
                return Ok(response(
                    StatusCode::BAD_REQUEST,
                    json!({"error":"invalid passthrough host"}),
                ));
            }
        };
        let active_pattern_count = passthrough
            .write()
            .map(|mut current| {
                *current = replacement;
                current.pattern_count()
            })
            .map_err(|_| Error::RegistryUnavailable)?;
        let operator_entry_count = normalized.len();
        let mut outcome = response(
            StatusCode::OK,
            json!({
                "status":"updated",
                "hosts":normalized.clone(),
                "operator_entry_count":operator_entry_count,
                "pattern_count":active_pattern_count
            }),
        );
        outcome.audit = Some(mutation(
            "admin.proxy_ignore_hosts_update",
            format!(
                "Proxy TLS passthrough list replaced ({operator_entry_count} operator entries, {active_pattern_count} active patterns)"
            ),
            json!({
                "hosts":normalized,
                "operator_entry_count":operator_entry_count,
                "pattern_count":active_pattern_count
            }),
        ));
        return Ok(outcome);
    }
    if method == Method::GET && path == "/admin/instance" {
        let Some(host) = command_centre else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"installed operator host identity unavailable"}),
            ));
        };
        let stable_id = match host.instance_id() {
            Ok(value) => value,
            Err(_) => {
                return Ok(response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"error":"durable operator host identity unavailable"}),
                ));
            }
        };
        #[cfg(feature = "host-lifecycle")]
        let desktop_present_available = safeyolo_host_lifecycle::desktop_present::available();
        #[cfg(not(feature = "host-lifecycle"))]
        let desktop_present_available = false;
        return Ok(response(
            StatusCode::OK,
            json!({
                "schema_version":1,
                "safeyolo_instance_id":stable_id,
                "host_user":host.user(),
                "host_executable":host.executable(),
                "host_root":host.root(),
                "host_config_path":host.config_path(),
                "webmitm_url":Value::Null,
                "command_centre_events":{"enabled":host.events_port().is_some(),"port":host.events_port()},
                "capabilities":{
                    "agent_inventory":true,
                    "agent_lifecycle":cfg!(feature = "host-lifecycle"),
                    "approvals":true,
                    "audit_events":host.events_port().is_some(),
                    "desktop_present":desktop_present_available
                }
            }),
        ));
    }
    #[cfg(feature = "coord-runtime")]
    if path == "/admin/support-grants"
        || path.starts_with("/admin/support-grants/")
        || path == "/admin/support-operations"
        || path.starts_with("/admin/support-operations/")
    {
        return support::respond(request, &path, task_state, service_audit).await;
    }
    if path == "/admin/approval-delegations" || path.starts_with("/admin/approval-delegations/") {
        return approvals::delegations(request, &path, policy_snapshot, task_state, service_audit)
            .await;
    }
    if path == "/admin/commander-push" {
        use safeyolo_proxy::command_centre::push;
        let Some(state) = task_state else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"Commander push is unavailable"}),
            ));
        };
        let data = push::data(state).map_err(|_| Error::ServiceMutation)?;
        let result = if method == Method::GET {
            push::configuration(&data)
        } else if method == Method::POST {
            let value = match read_json(request).await? {
                ParsedBody::Terminal(outcome) => return Ok(outcome),
                ParsedBody::Value(data) => data,
                ParsedBody::Absent => Json(Value::Null),
            };
            match value.0["operation"].as_str() {
                Some("pair") => {
                    push::pair(&data, value.0["registration_token"].as_str().unwrap_or(""))
                        .map(|()| json!({"paired":true}))
                }
                Some("unpair") => {
                    push::unpair(&data, value.0["registration_token"].as_str().unwrap_or(""))
                        .map(|()| json!({"paired":false}))
                }
                Some("test") => {
                    let id = safeyolo_proxy::command_centre::Host::from_config(
                        &state.read().map_err(|_| Error::ServiceMutation)?.config,
                    )
                    .ok()
                    .flatten()
                    .and_then(|host| host.instance_id().ok());
                    match id {
                        Some(id) => push::send(&data, &id, "test")
                            .await
                            .map(|()| json!({"status":"accepted_by_fcm"})),
                        None => Err("Installed instance identity unavailable.".into()),
                    }
                }
                _ => {
                    return Ok(response(
                        StatusCode::BAD_REQUEST,
                        json!({"error":"Choose pair, unpair, or test."}),
                    ));
                }
            }
        } else {
            return Ok(unsupported(method));
        };
        return Ok(match result {
            Ok(value) => response(StatusCode::OK, value),
            Err(error) => response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":error.to_string()}),
            ),
        });
    }
    if method == Method::GET && path == "/admin/approvals" {
        if let (Some(writer), Some(policy)) = (audit, policy_snapshot)
            && writer.approvals_enabled()
        {
            // Keep the accepted policy generation alive across reloads without
            // copying its expanded host lists into each listing worker.
            let (writer, policy, state) = (writer.clone(), Arc::clone(policy), task_state.cloned());
            return tokio::task::spawn_blocking(move || {
                let mut views = Vec::new();
                if let Err(error) = writer.approvals().for_each_pending_view(
                    &writer,
                    &policy,
                    state.as_ref(),
                    |view| views.push(view),
                ) {
                    return Ok(response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        json!({"error":error.to_string()}),
                    ));
                }
                Ok(response(StatusCode::OK, json!({"approvals":views})))
            })
            .await
            .map_err(|_| Error::ServiceMutation)?;
        }
        return Ok(response(StatusCode::OK, json!({"approvals":[]})));
    }
    if path.starts_with("/admin/approvals/") {
        return approvals::respond(
            request,
            &path,
            policy_snapshot,
            audit,
            task_state,
            service_audit,
        )
        .await;
    }

    if method == Method::GET && path == "/admin/agents" {
        if let Some(host) = command_centre {
            let result = match command_centre_agents(host, "list", None).await {
                Ok(value) => value,
                Err(_) => {
                    return Ok(response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        json!({"error":"agent inventory unavailable"}),
                    ));
                }
            };
            return Ok(command_centre_agent_response(result));
        }
        // Standalone native development launches retain their listener view.
        // An installed launch supplies the host inventory used by the Mac app.
        let Some(activity) = agent_activity else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"agent inventory unavailable"}),
            ));
        };
        let agents = activity
            .report(listeners, safeyolo_proxy::circuit_time())
            .map_err(|_| Error::RegistryUnavailable)?
            .render_json(false)
            .map_err(|_| Error::RegistryUnavailable)?;
        let agents: Value =
            serde_json::from_str(&agents).map_err(|_| Error::RegistryUnavailable)?;
        let reported = agents
            .get("agents")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new()));
        let agents = Value::Array(
            listeners
                .iter()
                .map(|listener| {
                    let mut entry = serde_json::Map::new();
                    entry.insert("agent_id".into(), Value::String(listener.agent_id.clone()));
                    entry.insert(
                        "socket_path".into(),
                        Value::String(listener.socket_path.to_string_lossy().into_owned()),
                    );
                    entry.insert("status".into(), Value::String("configured".into()));
                    if let Value::Object(discovered) = &reported
                        && let Some(Value::Object(info)) = discovered.get(&listener.agent_id)
                    {
                        if let Some(ip) = info.get("ip") {
                            entry.insert("ip".into(), ip.clone());
                        }
                        if let Some(last_seen) = info.get("last_seen") {
                            entry.insert("last_seen".into(), last_seen.clone());
                        }
                    }
                    Value::Object(entry)
                })
                .collect(),
        );
        return Ok(encoded(
            StatusCode::OK,
            "application/json",
            safeyolo_proxy::python_json::encode_indented(&json!({"agents":agents})),
            false,
        ));
    }
    if method == Method::POST
        && let Some((agent_id, action)) = path
            .strip_prefix("/admin/agents/")
            .and_then(|value| value.rsplit_once('/'))
        && matches!(action, "start" | "start-interactive" | "stop")
    {
        if !safeyolo_proxy::desktop_present::valid_agent_id(agent_id) {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"invalid agent id"}),
            ));
        }
        let body = match read_json(request).await? {
            ParsedBody::Terminal(outcome) => return Ok(outcome),
            ParsedBody::Absent => Value::Null,
            ParsedBody::Value(value) => value.0.clone(),
        };
        if !matches!(body, Value::Null) && !body.as_object().is_some_and(serde_json::Map::is_empty)
        {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"Agent lifecycle requests do not accept arguments"}),
            ));
        }
        let Some(host) = command_centre else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"agent lifecycle unavailable"}),
            ));
        };
        let result = match command_centre_agents(host, action, Some(agent_id)).await {
            Ok(value) => value,
            Err(_) => {
                return Ok(response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"error":"agent lifecycle unavailable"}),
                ));
            }
        };
        return Ok(command_centre_agent_response(result));
    }
    if let Some(agent_id) = path
        .strip_prefix("/admin/agents/")
        .and_then(|value| value.strip_suffix("/web"))
        && !agent_id.contains('/')
    {
        let method = method.clone();
        if !safeyolo_proxy::desktop_present::valid_agent_id(agent_id) {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"invalid agent id"}),
            ));
        }
        let parameters = if method == Method::GET {
            None
        } else {
            let data = match read_json(request).await? {
                ParsedBody::Terminal(outcome) => return Ok(outcome),
                ParsedBody::Absent => Value::Null,
                ParsedBody::Value(data) => data.0.clone(),
            };
            let parameters: safeyolo_proxy::desktop_present::web::Parameters =
                match serde_json::from_value(data) {
                    Ok(value) => value,
                    Err(_) => {
                        return Ok(response(
                            StatusCode::BAD_REQUEST,
                            json!({"error":"supply guest_port, audience and optional ttl_seconds/tailnet_port"}),
                        ));
                    }
                };
            if let Err(error) = parameters.validate() {
                return Ok(response(StatusCode::BAD_REQUEST, json!({"error":error})));
            }
            Some(parameters)
        };
        if method == Method::POST && task_state.is_none() {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"Active agent registry unavailable"}),
            ));
        }
        #[cfg(feature = "host-lifecycle")]
        {
            let publication = async {
                match method {
                    Method::GET => {
                        Ok(safeyolo_host_lifecycle::desktop_present::web::list(agent_id).await)
                    }
                    Method::POST => {
                        safeyolo_host_lifecycle::desktop_present::web::present(
                            task_state.unwrap(),
                            agent_id,
                            parameters.as_ref().unwrap(),
                            None,
                        )
                        .await
                    }
                    Method::DELETE => Ok(safeyolo_host_lifecycle::desktop_present::web::stop(
                        agent_id,
                        parameters.as_ref().unwrap(),
                    )
                    .await),
                    _ => {
                        return response(
                            StatusCode::METHOD_NOT_ALLOWED,
                            json!({"error":"use GET, POST or DELETE"}),
                        );
                    }
                }
                .map_or_else(
                    |error| {
                        response(
                            StatusCode::CONFLICT,
                            json!({"error":error.operator_json(),"agent_id":agent_id}),
                        )
                    },
                    |value| response(StatusCode::OK, value),
                )
            };
            return Ok(match command_centre {
                Some(host) => host.scope(publication).await,
                None => publication.await,
            });
        }
        #[cfg(not(feature = "host-lifecycle"))]
        {
            let _ = parameters;
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"Web publication is unavailable."}),
            ));
        }
    }
    if method == Method::POST
        && let Some(agent_id) = path
            .strip_prefix("/admin/agents/")
            .and_then(|value| value.strip_suffix("/desktop/present"))
        && !agent_id.contains('/')
    {
        if !safeyolo_proxy::desktop_present::valid_agent_id(agent_id) {
            return Ok(desktop_failure(
                agent_id,
                StatusCode::BAD_REQUEST,
                "invalid_agent_id",
                "invalid agent id",
                None,
            ));
        }
        let standalone = command_centre.is_none();
        // The authenticated operator can inspect a configured agent even if
        // its running listener is absent. present still resolves its host-owned
        // identity and refuses unknown agents; browser access stays preview-scoped.
        let data = match read_json(request).await? {
            ParsedBody::Terminal(outcome) => return Ok(outcome),
            ParsedBody::Absent => Value::Null,
            ParsedBody::Value(data) => data.0.clone(),
        };
        let approval_request_id = match data {
            Value::Null => None,
            Value::Object(fields) => match fields.get("approval_request_id") {
                None | Some(Value::Null) => None,
                Some(Value::String(value)) if !value.is_empty() && value.len() <= 128 => {
                    Some(value.clone())
                }
                Some(_) => {
                    return Ok(desktop_failure(
                        agent_id,
                        StatusCode::BAD_REQUEST,
                        "invalid_approval_request_id",
                        "approval_request_id must be a non-empty string",
                        None,
                    ));
                }
            },
            _ => {
                return Ok(desktop_failure(
                    agent_id,
                    StatusCode::BAD_REQUEST,
                    "invalid_body",
                    "request body must be an object",
                    None,
                ));
            }
        };
        let Some(state) = task_state else {
            return Ok(desktop_failure(
                agent_id,
                StatusCode::SERVICE_UNAVAILABLE,
                "agent_registry_unavailable",
                "Active agent registry unavailable",
                approval_request_id.as_deref(),
            ));
        };
        #[cfg(not(feature = "host-lifecycle"))]
        {
            let _ = (state, standalone);
            return Ok(desktop_failure(
                agent_id,
                StatusCode::SERVICE_UNAVAILABLE,
                "desktop_presenter_unavailable",
                "desktop presenter is unavailable",
                approval_request_id.as_deref(),
            ));
        }
        #[cfg(feature = "host-lifecycle")]
        {
            let presentation = safeyolo_host_lifecycle::desktop_present::present(
                state,
                agent_id.to_owned(),
                standalone,
            );
            let result = match match command_centre {
                Some(host) => host.scope(presentation).await,
                None => presentation.await,
            } {
                Ok(value) => value,
                Err(safeyolo_host_lifecycle::desktop_present::Error::NotFound) => {
                    return Ok(desktop_failure(
                        agent_id,
                        StatusCode::NOT_FOUND,
                        "agent_not_found",
                        "Agent not found",
                        approval_request_id.as_deref(),
                    ));
                }
                Err(safeyolo_host_lifecycle::desktop_present::Error::Unavailable) => {
                    return Ok(desktop_failure(
                        agent_id,
                        StatusCode::SERVICE_UNAVAILABLE,
                        "desktop_presenter_unavailable",
                        "desktop presenter is unavailable",
                        approval_request_id.as_deref(),
                    ));
                }
                Err(
                    safeyolo_host_lifecycle::desktop_present::Error::Failed
                    | safeyolo_host_lifecycle::desktop_present::Error::Preview(_),
                ) => {
                    return Ok(desktop_failure(
                        agent_id,
                        StatusCode::CONFLICT,
                        "desktop_presentation_failed",
                        "Desktop presentation failed",
                        approval_request_id.as_deref(),
                    ));
                }
            };
            let Some(fields) = result.as_object() else {
                return Ok(desktop_failure(
                    agent_id,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "desktop_presenter_protocol",
                    "desktop presenter returned an invalid result",
                    approval_request_id.as_deref(),
                ));
            };
            let audit = Audit::DesktopPresented(DesktopPresentationAudit {
                agent_id: agent_id.to_owned(),
                agent: fields
                    .get("agent")
                    .and_then(Value::as_str)
                    .unwrap_or(agent_id)
                    .to_owned(),
                url: fields
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                reused: fields
                    .get("reused")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                approval_request_id,
            });
            let mut outcome = response(StatusCode::OK, result);
            outcome.audit = Some(audit);
            return Ok(outcome);
        }
    }
    if method == Method::GET && path == "/modes" {
        let Some(modes) = operator_modes else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"operator mode state unavailable"}),
            ));
        };
        return Ok(response(
            StatusCode::OK,
            json!({"modes":mode_document(modes)}),
        ));
    }
    if method == Method::GET
        && let Some(addon) = path
            .strip_prefix("/plugins/")
            .and_then(|path| path.strip_suffix("/mode"))
    {
        let Some(modes) = operator_modes else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"operator mode state unavailable"}),
            ));
        };
        return Ok(operator_mode(modes, addon).unwrap_or_else(|| {
            response(
                StatusCode::NOT_FOUND,
                json!({"error":format!("addon '{addon}' not found or doesn't support mode switching")}),
            )
        }));
    }
    if (method == Method::PUT && path == "/modes")
        || (method == Method::PUT && path.starts_with("/plugins/") && path.ends_with("/mode"))
    {
        let Some(modes) = operator_modes else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"operator mode state unavailable"}),
            ));
        };
        let addon = if path == "/modes" {
            None
        } else {
            path.strip_prefix("/plugins/")
                .and_then(|path| path.strip_suffix("/mode"))
        };
        let data = match read_json(request).await? {
            ParsedBody::Terminal(outcome) => return Ok(outcome),
            ParsedBody::Absent => Json(Value::Null),
            ParsedBody::Value(data) => data,
        };
        let Some(mode) = parse_mode(&data.0) else {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"mode must be 'warn' or 'block'"}),
            ));
        };
        let mode = mode.to_owned();
        let block = mode == "block";
        let addons = addon.map_or_else(
            || vec!["network-guard", "credential-guard", "pattern-scanner"],
            |addon| vec![addon],
        );
        if addons.iter().any(|addon| modes.options(addon).is_none()) {
            return Ok(response(
                StatusCode::NOT_FOUND,
                json!({"error":"addon not found or doesn't support mode switching"}),
            ));
        }
        for addon in &addons {
            modes.set(addon, block);
        }
        let results = addons
            .iter()
            .map(|addon| ((*addon).to_owned(), Value::String("updated".into())))
            .collect::<serde_json::Map<_, _>>();
        let mut outcome = response(
            StatusCode::OK,
            if let Some(addon) = addon {
                let options = modes
                    .options(addon)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(name, _)| (name.to_owned(), Value::Bool(block)))
                    .collect::<serde_json::Map<_, _>>();
                json!({"addon":addon,"mode":mode,"options":options,"status":"updated"})
            } else {
                json!({"status":"updated","mode":mode,"results":results})
            },
        );
        // Keep the audit payload independent of the mutable response view.
        outcome.audit = Some(if let Some(addon) = addon {
            Audit::ModeChanged {
                addon: addon.into(),
                mode,
                client_ip: client_ip.unwrap_or_default().to_owned(),
            }
        } else {
            Audit::ModeChanged {
                addon: "all".into(),
                mode,
                client_ip: client_ip.unwrap_or_default().to_owned(),
            }
        });
        return Ok(outcome);
    }
    if method == Method::GET && path == "/admin/policy/baseline" {
        if policy.and_then(Policy::native_controls).is_some() {
            let Some(state) = task_state else {
                return Ok(response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"error":"runtime is unavailable"}),
                ));
            };
            let state = state.clone();
            let result =
                tokio::task::spawn_blocking(move || safeyolo_proxy::native_policy_status(&state))
                    .await
                    .map_err(|_| Error::ServiceMutation)?;
            return Ok(match result {
                Ok(status) => response(StatusCode::OK, status),
                Err(error) => response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"error":error.to_string()}),
                ),
            });
        }
        return Ok(get_baseline(policy, policy_path).await);
    }
    if method == Method::GET
        && let Some(name) = path.strip_prefix("/admin/project/")
    {
        let Ok(name) = percent_encoding::percent_decode_str(name).decode_utf8() else {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"project name must be UTF-8"}),
            ));
        };
        let (Some(state), Some(writer)) = (task_state, audit) else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"project policy owner unavailable"}),
            ));
        };
        let (state, writer, name) = (state.clone(), writer.clone(), name.into_owned());
        return tokio::task::spawn_blocking(move || {
            Ok(
                match safeyolo_proxy::approvals::pending::policy_change::show_project(
                    &state, &writer, &name,
                ) {
                    Ok(view) => response(StatusCode::OK, view),
                    Err(error) => {
                        response(StatusCode::CONFLICT, json!({"error":error.to_string()}))
                    }
                },
            )
        })
        .await
        .map_err(|_| Error::ServiceMutation)?;
    }
    if method == Method::POST && path == "/admin/project/review" {
        let data = match read_json(request).await? {
            ParsedBody::Value(data) => data.0.clone(),
            ParsedBody::Terminal(outcome) => return Ok(outcome),
            ParsedBody::Absent => Value::Null,
        };
        let Ok(input) = serde_json::from_value::<safeyolo_proxy::project::AdoptionRequest>(data)
        else {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"supply operation_id and a resolved project candidate with explicit deployment selections"}),
            ));
        };
        let (Some(state), Some(writer), Some(owner)) = (task_state, audit, service_audit) else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"project policy owner unavailable"}),
            ));
        };
        let (state, writer) = (state.clone(), writer.clone());
        return owner.mutation_owner.spawn_blocking(move || {
            Ok(match safeyolo_proxy::approvals::pending::policy_change::prepare_project(&state, &writer, &input) {
                Ok(view) => response(StatusCode::OK, view),
                Err(error) => response(StatusCode::CONFLICT, json!({"error":error.to_string(),"next_action":"inspect the original operation_id through approvals show before retrying; no project effect was replayed"})),
            })
        }).await?.await.map_err(|_|Error::ServiceMutation)?;
    }
    if method == Method::POST && path == "/admin/policy/restore" {
        let data = match read_json(request).await? {
            ParsedBody::Value(data) => data.0.clone(),
            ParsedBody::Terminal(outcome) => return Ok(outcome),
            ParsedBody::Absent => Value::Null,
        };
        let Ok(input) = serde_json::from_value::<
            safeyolo_proxy::approvals::pending::policy_change::Restore,
        >(data) else {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"supply approval_id and a new operation_id to prepare deliberate restore"}),
            ));
        };
        let (Some(state), Some(writer), Some(owner)) = (task_state, audit, service_audit) else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"policy restore owner unavailable"}),
            ));
        };
        let (state, writer) = (state.clone(), writer.clone());
        return owner.mutation_owner.spawn_blocking(move || {
            Ok(match safeyolo_proxy::approvals::pending::policy_change::restore(&state,&writer,&input) {
                Ok(value)=>response(StatusCode::OK,value),
                Err(error)=>response(StatusCode::CONFLICT,json!({"error":error.to_string(),"next_action":"read the original operation_id; no restore decision is implied by preparation"})),
            })
        }).await?.await.map_err(|_|Error::ServiceMutation)?;
    }
    if method == Method::POST && path == "/admin/policy/assess" {
        let data = match read_json(request).await? {
            ParsedBody::Value(data) => data.0.clone(),
            ParsedBody::Terminal(outcome) => return Ok(outcome),
            ParsedBody::Absent => Value::Null,
        };
        let input: safeyolo_proxy::services::effects::policy::Candidate =
            match serde_json::from_value(data) {
                Ok(input) => input,
                Err(_) => {
                    return Ok(response(
                        StatusCode::BAD_REQUEST,
                        json!({"error":"supply snapshot_request_id, complete TOML source and installed definition_version only"}),
                    ));
                }
            };
        let (Some(state), Some(writer)) = (task_state, audit) else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"assessment owner unavailable"}),
            ));
        };
        let (state, writer) = (state.clone(), writer.clone());
        return Ok(
            match tokio::task::spawn_blocking(move || {
                safeyolo_proxy::approvals::pending::policy_assessment::operator(
                    &state, &writer, &input,
                )
            })
            .await
            {
                Ok(Ok(value)) => response(StatusCode::OK, value),
                Ok(Err(error)) => {
                    response(StatusCode::BAD_REQUEST, json!({"error":error.to_string()}))
                }
                Err(_) => response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"error":"assessment unavailable; no candidate was applied or submitted"}),
                ),
            },
        );
    }
    if method == Method::POST && path == "/admin/policy/validate" {
        if policy.and_then(Policy::native_controls).is_some() {
            let data = match read_json(request).await? {
                ParsedBody::Value(data) => data,
                ParsedBody::Terminal(outcome) => return Ok(outcome),
                ParsedBody::Absent => Json(Value::Null),
            };
            let Some(source) = data.0.get("source").and_then(Value::as_str) else {
                return Ok(response(
                    StatusCode::BAD_REQUEST,
                    json!({"error":"validation requires TOML 'source'"}),
                ));
            };
            let path = match require_policy_path(policy_path) {
                Ok(path) => path,
                Err(outcome) => return Ok(*outcome),
            };
            let registry = policy
                .and_then(Policy::gateway)
                .and_then(|gateway| gateway.registry());
            return Ok(
                match Policy::native_source(
                    source,
                    path,
                    registry,
                    safeyolo_proxy::policy::current_time_ms(),
                ) {
                    Ok(_) => response(StatusCode::OK, json!({"valid":true})),
                    Err(error) => response(
                        StatusCode::BAD_REQUEST,
                        json!({"valid":false,"error":error.to_string()}),
                    ),
                },
            );
        }
        let mut data = match read_json(request).await? {
            ParsedBody::Terminal(outcome) => return Ok(outcome),
            ParsedBody::Absent => Json(Value::Null),
            ParsedBody::Value(data) => data,
        };
        let Some(content) = data
            .0
            .as_object_mut()
            .and_then(|object| object.remove("content"))
        else {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"missing 'content' field"}),
            ));
        };
        let Some(content) = content.as_str() else {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"content must be a string"}),
            ));
        };
        return Ok(
            match Policy::parse(content, safeyolo_proxy::policy::Format::Yaml) {
                Ok(_) => response(StatusCode::OK, json!({"valid":true})),
                Err(error) => policy_error(error),
            },
        );
    }
    if method == Method::POST && path == "/admin/policy/baseline/approve" {
        let mut data = match read_json(request).await? {
            ParsedBody::Terminal(outcome) => return Ok(outcome),
            ParsedBody::Absent => Json(Value::Null),
            ParsedBody::Value(data) => data,
        };
        let fields = data.0.as_object_mut().ok_or(Error::NonObjectBody)?;
        let Some(destination) = fields
            .get("destination")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        else {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"missing 'destination' field"}),
            ));
        };
        let Some(credential_value) = fields.get("cred_id") else {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"missing 'cred_id' field"}),
            ));
        };
        let credentials = match credential_value {
            Value::String(value) if !value.is_empty() => vec![value.clone()],
            Value::Array(values)
                if !values.is_empty()
                    && values
                        .iter()
                        .all(|value| value.as_str().is_some_and(|value| !value.is_empty())) =>
            {
                values
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            }
            _ => {
                return Ok(response(
                    StatusCode::BAD_REQUEST,
                    json!({"error":"'cred_id' must be a non-empty string or list of strings"}),
                ));
            }
        };
        let explicit_agent = match fields.get("agent") {
            None | Some(Value::Null) => None,
            Some(Value::String(value)) if !value.is_empty() => Some(value.clone()),
            Some(_) => {
                return Ok(response(
                    StatusCode::BAD_REQUEST,
                    json!({"error":"'agent' must be a non-empty string"}),
                ));
            }
        };
        let mut approval_id = None;
        let mut action_agent = None;
        if let Some(expected) = fields.get("approval_action") {
            let current = match (
                audit,
                policy,
                fields.get("approval_request_id").and_then(Value::as_str),
            ) {
                (Some(writer), Some(policy), Some(id)) => {
                    safeyolo_proxy::approvals::pending::lookup(writer, id)
                        .and_then(|record| {
                            record
                                .map(|record| {
                                    safeyolo_proxy::approvals::pending::current_view(
                                        writer, policy, &record, task_state,
                                    )
                                })
                                .transpose()
                        })
                        .map_err(|_| "credential approval state unavailable")
                }
                _ => Err("credential approval evidence unavailable"),
            };
            match current {
                Ok(Some(view))
                    if view["status"] == "pending"
                        && view["action"]["kind"] == "credential_allow"
                        && view["action"] == *expected
                        && view["action"]["host"] == destination
                        && view["action"]["credentials"] == json!(credentials)
                        && view["action"]["agent"]
                            .as_str()
                            .is_some_and(|a| !a.is_empty())
                        && explicit_agent
                            .as_deref()
                            .is_none_or(|a| view["action"]["agent"].as_str() == Some(a)) =>
                {
                    approval_id = view["approval_id"].as_str().map(str::to_owned);
                    action_agent = view["action"]["agent"].as_str().map(str::to_owned);
                }
                Ok(_) => {
                    return Ok(response(
                        StatusCode::CONFLICT,
                        json!({"error":"credential request is resolved or changed; inspect the pending requests again before deciding"}),
                    ));
                }
                Err(error) => {
                    return Ok(response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        json!({"error":error}),
                    ));
                }
            }
        }
        let agent = action_agent.or(explicit_agent);
        let tier = fields
            .get("tier")
            .and_then(Value::as_str)
            .unwrap_or("explicit");
        if !matches!(tier, "explicit" | "inferred") {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"tier must be 'explicit' or 'inferred'"}),
            ));
        }
        let path = match require_policy_path(policy_path) {
            Ok(path) => path,
            Err(outcome) => return Ok(*outcome),
        };
        let added = {
            let destination = destination.to_owned();
            let credential_value = credential_value.clone();
            let tier = tier.to_owned();
            let client_ip = client_ip.map(str::to_owned);
            let agent = agent.clone();
            move |count| {
                let mut body = json!({"status":"added","destination":destination,"cred_id":credential_value,"tier":tier,"permission_count":count});
                let mut details = json!({"client_ip":client_ip,"destination":destination,"cred_id":credential_value,"tier":tier});
                if let Some(agent) = &agent {
                    body["agent"] = json!(agent);
                    details["agent"] = json!(agent);
                }
                let mut outcome = response(StatusCode::OK, body);
                outcome.audit = Some(mutation(
                    "admin.approval_added",
                    format!(
                        "Baseline approval added for {}",
                        safeyolo_proxy::network_guard::sanitize(&destination)
                    ),
                    details,
                ));
                outcome
            }
        };
        if policy.and_then(Policy::native_controls).is_some() {
            let (Some(state), Some(audit)) = (task_state, service_audit) else {
                return Ok(response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"error":"credential approval activation is unavailable"}),
                ));
            };
            let state = state.clone();
            let destination = destination.to_owned();
            let writer = audit.writer.clone();
            let client_ip = zeroize::Zeroizing::new(audit.client_ip.to_owned());
            let target = zeroize::Zeroizing::new(audit.target.to_owned());
            // Retain activation and its audit attempt if the caller disconnects,
            // as with policy apply and service policy edits.
            return audit
                .mutation_owner
                .spawn_blocking(move || {
                    let mut outcome =
                        match safeyolo_proxy::edit_native_policy_document(&state, |document| {
                            safeyolo_proxy::approvals::insert_credentials_for_agent(
                                document,
                                &destination,
                                agent.as_deref(),
                                &credentials,
                                approval_id.as_deref(),
                            )
                        }) {
                            Ok(count) => added(count),
                            Err(error) => credential_approval_error(error),
                        }
                        .submit_audit(&writer, &client_ip, &target)?;
                    outcome.audit = None;
                    Ok(outcome)
                })
                .await?
                .await
                .map_err(|_| Error::ServiceMutation)?;
        }
        let count = match safeyolo_proxy::approvals::allow_credentials_for_agent(
            path,
            destination,
            agent.as_deref(),
            &credentials,
            approval_id.as_deref(),
            |_| Ok(()),
        ) {
            Ok(count) => count,
            Err(error) => return Ok(policy_error(error)),
        };
        return Ok(added(count));
    }
    if method == Method::POST && path == "/admin/policy/baseline/deny" {
        let mut data = match read_json(request).await? {
            ParsedBody::Terminal(outcome) => return Ok(outcome),
            ParsedBody::Absent => Json(Value::Null),
            ParsedBody::Value(data) => data,
        };
        let fields = data.0.as_object_mut().ok_or(Error::NonObjectBody)?;
        let Some(destination) = fields
            .get("destination")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        else {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"missing 'destination' field"}),
            ));
        };
        let Some(credential) = fields
            .get("cred_id")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        else {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"missing 'cred_id' field"}),
            ));
        };
        let reason = fields
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("user_denied");
        let approval_request_id = fields
            .get("approval_request_id")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty());
        let mut outcome = response(
            StatusCode::OK,
            json!({"status":"logged","destination":destination,"cred_id":credential,"reason":reason}),
        );
        let mut details = json!({
            "client_ip":client_ip,
            "destination":destination,
            "cred_id":credential,
            "reason":reason
        });
        if let Some(approval_request_id) = approval_request_id {
            details["approval_request_id"] = Value::String(approval_request_id.to_owned());
        }
        outcome.audit = Some(mutation(
            "admin.denial",
            format!(
                "Credential denied for {}",
                safeyolo_proxy::network_guard::sanitize(destination)
            ),
            details,
        ));
        return Ok(outcome);
    }
    if method == Method::PUT && path == "/admin/policy/baseline" {
        let mut data = match read_json(request).await? {
            ParsedBody::Terminal(outcome) => return Ok(outcome),
            ParsedBody::Absent => Json(Value::Null),
            ParsedBody::Value(data) => data,
        };
        if policy.and_then(Policy::native_controls).is_some() {
            let Some(source) = data.0.get("source").and_then(Value::as_str) else {
                return Ok(response(
                    StatusCode::BAD_REQUEST,
                    json!({"error":"policy apply requires TOML 'source'"}),
                ));
            };
            let (Some(state), Some(audit)) = (task_state, service_audit) else {
                return Ok(response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"error":"runtime is unavailable"}),
                ));
            };
            let state = state.clone();
            let source = zeroize::Zeroizing::new(source.to_owned());
            let expected_source = match data.0.get("expected_source") {
                None => None,
                Some(Value::String(source)) => Some(zeroize::Zeroizing::new(source.clone())),
                Some(_) => {
                    return Ok(response(
                        StatusCode::BAD_REQUEST,
                        json!({"error":"expected_source must be a string"}),
                    ));
                }
            };
            let expected_feed = match data.0.get("expected_feed") {
                None | Some(Value::Null) => None,
                Some(value) => match (
                    value["name"].as_str(),
                    value["configuration_digest"].as_str(),
                ) {
                    (Some(name), Some(digest)) => Some((name.to_owned(), digest.to_owned())),
                    _ => {
                        return Ok(response(
                            StatusCode::BAD_REQUEST,
                            json!({"error":"expected_feed requires name and configuration_digest strings"}),
                        ));
                    }
                },
            };
            let writer = audit.writer.clone();
            let client_ip = zeroize::Zeroizing::new(audit.client_ip.to_owned());
            let target = zeroize::Zeroizing::new(audit.target.to_owned());
            return audit.mutation_owner.spawn_blocking(move || {
                let mut outcome = match safeyolo_proxy::apply_native_policy(&state, &source, expected_source.as_ref().map(|value| value.as_str()), expected_feed.as_ref().map(|(name,digest)| (name.as_str(),digest.as_str()))) {
                    Ok(result) => {
                        let mut outcome = response(StatusCode::OK, result);
                        outcome.audit = Some(Audit::PolicyActivated);
                        outcome
                    }
                    Err(error) => response(StatusCode::BAD_REQUEST, json!({
                        "error":error.to_string(), "status":"rejected",
                        "repair":"Run policy show to inspect saved and active state, then correct the cause and apply a valid file."
                    })),
                }.submit_audit(&writer, &client_ip, &target)?;
                outcome.audit = None;
                Ok(outcome)
            }).await?.await.map_err(|_| Error::ServiceMutation)?;
        }
        let Some(policy_data) = data
            .0
            .as_object_mut()
            .and_then(|object| object.remove("policy"))
        else {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"missing 'policy' field in request body"}),
            ));
        };
        let path = match require_policy_path(policy_path) {
            Ok(path) => path,
            Err(outcome) => return Ok(*outcome),
        };
        let permission_count = match safeyolo_proxy::approvals::update_policy(
            path,
            false,
            |current, context| {
                safeyolo_proxy::policy::toml_format::merge_json_into_document(
                    current,
                    &policy_data,
                    context,
                )
                .map_err(|()| {
                    safeyolo_proxy::approvals::invalid("policy contains a TOML-incompatible value")
                })?;
                let rendered = safeyolo_proxy::policy::restore_large_toml_integers(
                    &current.to_string(),
                    context,
                );
                let candidate = Policy::native_source(
                    &rendered,
                    path,
                    policy
                        .and_then(Policy::gateway)
                        .and_then(|gateway| gateway.registry()),
                    safeyolo_proxy::policy::current_time_ms(),
                )
                .map_err(|error| safeyolo_proxy::approvals::invalid(error.to_string()))?;
                Ok(candidate.baseline_permissions_count().unwrap_or(0))
            },
            |_| Ok(()),
        ) {
            Ok(count) => count,
            Err(error) => return Ok(policy_error(error)),
        };
        let mut outcome = response(
            StatusCode::OK,
            json!({"status":"updated","permission_count":permission_count,"message":"Baseline policy updated"}),
        );
        outcome.audit = Some(mutation(
            "admin.baseline_update",
            format!("Baseline policy updated: {permission_count} permissions"),
            json!({"client_ip":client_ip,"permission_count":permission_count}),
        ));
        return Ok(outcome);
    }
    if method == Method::POST
        && matches!(
            path.as_str(),
            "/admin/policy/host/allow"
                | "/admin/policy/host/deny"
                | "/admin/policy/host/rate"
                | "/admin/policy/host/bypass"
        )
    {
        let mut data = match read_json(request).await? {
            ParsedBody::Terminal(outcome) => return Ok(outcome),
            ParsedBody::Absent => Json(Value::Null),
            ParsedBody::Value(data) => data,
        };
        let fields = data.0.as_object_mut().ok_or(Error::NonObjectBody)?;
        let Some(host) = fields
            .get("host")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        else {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"missing 'host' field"}),
            ));
        };
        let port = match fields.get("port") {
            None | Some(Value::Null) => None,
            Some(Value::Number(value)) => match value
                .as_u64()
                .and_then(|value| u16::try_from(value).ok())
                .filter(|value| *value > 0)
            {
                Some(value) => Some(value),
                None => {
                    return Ok(response(
                        StatusCode::BAD_REQUEST,
                        json!({"error":"port must be an integer from 1 to 65535"}),
                    ));
                }
            },
            _ => {
                return Ok(response(
                    StatusCode::BAD_REQUEST,
                    json!({"error":"port must be an integer from 1 to 65535"}),
                ));
            }
        };
        let agent = fields.get("agent").and_then(Value::as_str);
        let scope = match safeyolo_proxy::approvals::NetworkScope::new(host, agent, port) {
            Ok(scope) => scope,
            Err(error) => return Ok(policy_error(error)),
        };
        let policy_file = match require_policy_path(policy_path) {
            Ok(path) => path,
            Err(outcome) => return Ok(*outcome),
        };
        let (body, event, body_value) = match path.as_str() {
            "/admin/policy/host/allow" => {
                let rate = fields.get("rate").and_then(Value::as_u64);
                match safeyolo_proxy::approvals::allow_host(policy_file, &scope, rate, |_| Ok(())) {
                    Ok(result) => (
                        response(
                            StatusCode::OK,
                            json!({"status":"added","host":result.host,"rate":result.rate,"agent":result.agent,"port":result.port}),
                        ),
                        "admin.host_allowed",
                        json!({"client_ip":client_ip,"host":result.host,"rate":result.rate,"agent":result.agent,"port":result.port}),
                    ),
                    Err(error) => return Ok(policy_error(error)),
                }
            }
            "/admin/policy/host/deny" => {
                let expires = fields.get("expires").and_then(Value::as_str);
                match safeyolo_proxy::approvals::deny_host(policy_file, &scope, expires, |_| Ok(()))
                {
                    Ok(result) => (
                        response(
                            StatusCode::OK,
                            json!({"status":"denied","host":result.host,"expires":result.expires,"agent":result.agent,"port":result.port}),
                        ),
                        "admin.host_denied",
                        json!({"client_ip":client_ip,"host":result.host,"expires":result.expires,"agent":result.agent,"port":result.port}),
                    ),
                    Err(error) => return Ok(policy_error(error)),
                }
            }
            "/admin/policy/host/rate" => {
                let Some(rate) = fields
                    .get("rate")
                    .and_then(Value::as_u64)
                    .filter(|value| *value > 0)
                else {
                    return Ok(response(
                        StatusCode::BAD_REQUEST,
                        json!({"error":"'rate' must be a positive integer"}),
                    ));
                };
                match safeyolo_proxy::approvals::update_host_rate(policy_file, &scope, rate, |_| {
                    Ok(())
                }) {
                    Ok(old) => (
                        response(
                            StatusCode::OK,
                            json!({"status":"updated","host":host,"old_rate":old,"new_rate":rate}),
                        ),
                        "admin.host_rate_updated",
                        json!({"client_ip":client_ip,"host":host,"old_rate":old,"new_rate":rate}),
                    ),
                    Err(error) => return Ok(policy_error(error)),
                }
            }
            _ => {
                let Some(addon) = fields
                    .get("addon")
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty())
                else {
                    return Ok(response(
                        StatusCode::BAD_REQUEST,
                        json!({"error":"missing 'addon' field"}),
                    ));
                };
                match safeyolo_proxy::approvals::add_host_bypass(policy_file, &scope, addon, |_| {
                    Ok(())
                }) {
                    Ok(bypass) => (
                        response(
                            StatusCode::OK,
                            json!({"status":"updated","host":host,"bypass":bypass}),
                        ),
                        "admin.host_bypass_added",
                        json!({"client_ip":client_ip,"host":host,"addon":addon,"bypass":bypass}),
                    ),
                    Err(error) => return Ok(policy_error(error)),
                }
            }
        };
        let mut outcome = body;
        outcome.audit = Some(mutation(event, "Operator host policy updated", body_value));
        return Ok(outcome);
    }
    if method == Method::GET && path == "/admin/services" {
        return services::catalogue(policy, task_state);
    }
    if method == Method::GET
        && let Some(agent) = services::agent_path(&path)
    {
        return services::authorized(policy, &services::decode_name(agent)?);
    }
    if method == Method::POST
        && let Some(agent) = services::agent_path(&path)
    {
        let agent = services::decode_name(agent)?;
        return services::authorize(
            request,
            agent,
            policy,
            policy_path,
            service_audit,
            task_state,
        )
        .await;
    }
    if method == Method::DELETE
        && let Some((agent, service)) = services::revocation_path(&path)
    {
        return services::revoke(
            request,
            services::decode_name(agent)?,
            services::decode_name(service)?,
            policy_path,
            service_audit,
            task_state.filter(|_| policy.and_then(Policy::native_controls).is_some()),
        )
        .await;
    }
    if path == "/admin/gateway/grant"
        || path == "/admin/gateway/grants"
        || path == "/admin/gateway/contract-binding"
        || path.starts_with("/admin/gateway/grants/")
    {
        return gateway::respond(request, &path, policy, service_audit.as_ref(), task_state).await;
    }
    if path.starts_with("/admin/traffic/") {
        let path = path.to_owned();
        return traffic::respond(request, &path, view).await;
    }
    if method == Method::GET && path == "/admin/resources" {
        let Some(state) = task_state else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"resource runtime unavailable"}),
            ));
        };
        let deep = request
            .uri()
            .query()
            .is_some_and(|q| q.split('&').any(|p| p == "deep=true"));
        let query = request.uri().query().unwrap_or("");
        let offset = query
            .split('&')
            .find_map(|p| p.strip_prefix("offset="))
            .unwrap_or("0")
            .parse::<usize>();
        let Ok(offset) = offset else {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"resource offset must be a nonnegative integer"}),
            ));
        };
        let stream = query
            .split('&')
            .find_map(|p| p.strip_prefix("stream="))
            .map(|s| {
                percent_encoding::percent_decode_str(s)
                    .decode_utf8()
                    .map(|s| s.into_owned())
            })
            .transpose();
        let Ok(stream) = stream else {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"resource stream must be UTF-8"}),
            ));
        };
        return Ok(
            match safeyolo_proxy::operator_stats::resources::report(
                state, None, deep, offset, stream,
            )
            .await
            {
                Ok(value) => response(StatusCode::OK, value),
                Err(_) => response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"status":"unavailable","error":"resource collection unavailable"}),
                ),
            },
        );
    }
    if method == Method::GET
        && path == "/stats"
        && let Some(stats) = stats
    {
        let allocator = request
            .uri()
            .query()
            .is_some_and(|query| query.split('&').any(|field| field == "allocator=true"));
        let body = stats(allocator)
            .await
            .map_err(|_| Error::StatsReporting)?
            .render_json(true)
            .map_err(|error| Error::CircuitOperation(error.kind().into()))?;
        return Ok(encoded(StatusCode::OK, "application/json", body, false));
    }
    if method == Method::GET && path == "/metrics" {
        let Some(state) = task_state else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"metrics runtime unavailable"}),
            ));
        };
        let runtime = state.read().map_err(|_| Error::StatsReporting)?.clone();
        let body = runtime
            .metrics
            .get_prometheus(safeyolo_proxy::circuit_time)
            .map_err(|_| Error::StatsReporting)?;
        return Ok(encoded(
            StatusCode::OK,
            "text/plain; version=0.0.4; charset=utf-8",
            body,
            false,
        ));
    }
    if method == Method::POST && path == "/admin/circuit-breaker/reset" {
        return reset_circuit(request, circuits).await;
    }
    if (method == Method::GET && path == "/admin/budgets")
        || (method == Method::POST && path == "/admin/budgets/reset")
    {
        let Some(policy) = policy else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"Operator budget endpoint unavailable with the temporary policy adapter"}),
            ));
        };
        return if method == Method::GET {
            budget_report(policy, safeyolo_proxy::policy::current_time_ms())
        } else {
            reset_budgets(request, policy).await
        };
    }
    let task_path = path.strip_prefix("/admin/policy/task/");
    if !matches!(
        *method,
        Method::GET | Method::PUT | Method::POST | Method::DELETE
    ) || task_path.is_none()
    {
        return Ok(response(
            StatusCode::NOT_FOUND,
            json!({"error":"not found"}),
        ));
    }
    let task_path = task_path.expect("task route checked");
    if method == Method::POST
        && let Some(task_id) = task_path.strip_suffix("/activate")
    {
        if task_id.is_empty() {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"missing task_id"}),
            ));
        }
        let Some(state) = task_state else {
            return Ok(response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":"task activation unavailable"}),
            ));
        };
        let permission_count = match safeyolo_proxy::activate_registered_task(state, task_id) {
            Ok(count) => count,
            Err(safeyolo_proxy::TaskPolicyActivationError::Registry(tasks::Error::NotFound)) => {
                return Ok(response(
                    StatusCode::NOT_FOUND,
                    json!({"error":format!("Task policy '{task_id}' not found")}),
                ));
            }
            Err(safeyolo_proxy::TaskPolicyActivationError::Registry(
                tasks::Error::InvalidId | tasks::Error::InvalidPolicy,
            ))
            | Err(safeyolo_proxy::TaskPolicyActivationError::Invalid) => {
                return Ok(response(
                    StatusCode::BAD_REQUEST,
                    json!({"error":"invalid task policy"}),
                ));
            }
            Err(safeyolo_proxy::TaskPolicyActivationError::Registry(tasks::Error::Poisoned))
            | Err(safeyolo_proxy::TaskPolicyActivationError::Unavailable) => {
                return Err(Error::RegistryUnavailable);
            }
        };
        let mut outcome = response(
            StatusCode::OK,
            json!({
                "status":"activated", "task_id":task_id, "permission_count":permission_count,
                "message":"Task policy activated"
            }),
        );
        outcome.audit = Some(Audit::TaskUpdated {
            task_id: task_id.to_owned(),
            permission_count,
        });
        return Ok(outcome);
    }
    if method == Method::POST {
        return Ok(response(
            StatusCode::NOT_FOUND,
            json!({"error":"not found"}),
        ));
    }
    let task_id = task_path;
    if task_id.is_empty() {
        return Ok(response(
            StatusCode::BAD_REQUEST,
            json!({"error":"missing task_id"}),
        ));
    }
    if method == Method::GET {
        let task = registry
            .get(task_id)
            .map_err(|_| Error::RegistryUnavailable)?;
        return Ok(match task {
            Some(task) => {
                let task_id = Value::String(task_id.into());
                let text = safeyolo_proxy::python_json::encode_indented_fields(&[
                    ("task_id", &task_id),
                    ("policy", task.document()),
                ]);
                encoded(StatusCode::OK, "application/json", text, false)
            }
            None => response(
                StatusCode::NOT_FOUND,
                json!({"error":format!("Task policy '{task_id}' not found")}),
            ),
        });
    }
    if method == Method::DELETE {
        let removed = if let Some(state) = task_state {
            match safeyolo_proxy::clear_registered_task(state, task_id) {
                Ok(removed) => removed,
                Err(safeyolo_proxy::TaskPolicyActivationError::Registry(
                    tasks::Error::InvalidId,
                )) => {
                    return Ok(response(
                        StatusCode::BAD_REQUEST,
                        json!({"error":"Invalid task ID"}),
                    ));
                }
                Err(safeyolo_proxy::TaskPolicyActivationError::Registry(
                    tasks::Error::Poisoned,
                ))
                | Err(safeyolo_proxy::TaskPolicyActivationError::Unavailable) => {
                    return Err(Error::RegistryUnavailable);
                }
                Err(safeyolo_proxy::TaskPolicyActivationError::Invalid) => {
                    return Ok(response(
                        StatusCode::BAD_REQUEST,
                        json!({"error":"invalid task policy"}),
                    ));
                }
                Err(safeyolo_proxy::TaskPolicyActivationError::Registry(
                    tasks::Error::InvalidPolicy | tasks::Error::NotFound,
                )) => unreachable!("clear does not validate or look up a missing task"),
            }
        } else {
            registry
                .clear(task_id)
                .map_err(|_| Error::RegistryUnavailable)?
        };
        if !removed {
            return Ok(response(
                StatusCode::NOT_FOUND,
                json!({"error":format!("Task policy '{task_id}' not found")}),
            ));
        }
        let mut outcome = response(
            StatusCode::OK,
            json!({"status":"cleared","task_id":task_id,"message":"Task policy cleared"}),
        );
        outcome.audit = Some(Audit::TaskCleared {
            task_id: task_id.to_owned(),
        });
        return Ok(outcome);
    }
    let task_id = task_id.to_owned();
    let mut data = match read_json(request).await? {
        ParsedBody::Terminal(outcome) => return Ok(outcome),
        ParsedBody::Absent => Json(Value::Null),
        ParsedBody::Value(data) => data,
    };
    if !truthy(&data.0) {
        return Ok(response(
            StatusCode::BAD_REQUEST,
            json!({"error":"missing request body"}),
        ));
    }
    let object = data.0.as_object_mut().ok_or(Error::NonObjectBody)?;
    let Some(raw) = object.get_mut("policy").filter(|value| !value.is_null()) else {
        return Ok(response(
            StatusCode::BAD_REQUEST,
            json!({"error":"missing 'policy' field in request body"}),
        ));
    };
    let upsert = match task_state {
        Some(state) => match safeyolo_proxy::register_task(state, &task_id, raw.take()) {
            Ok(result) => result,
            Err(safeyolo_proxy::TaskPolicyActivationError::Registry(
                error @ (tasks::Error::InvalidId | tasks::Error::InvalidPolicy),
            )) => {
                return Ok(response(
                    StatusCode::BAD_REQUEST,
                    json!({"error":error.to_string()}),
                ));
            }
            Err(safeyolo_proxy::TaskPolicyActivationError::Registry(tasks::Error::Poisoned))
            | Err(safeyolo_proxy::TaskPolicyActivationError::Unavailable) => {
                return Err(Error::RegistryUnavailable);
            }
            Err(safeyolo_proxy::TaskPolicyActivationError::Invalid)
            | Err(safeyolo_proxy::TaskPolicyActivationError::Registry(tasks::Error::NotFound)) => {
                unreachable!("registration does not activate or look up tasks")
            }
        },
        None => match registry.upsert(&task_id, raw.take()) {
            Ok(result) => result,
            Err(error @ (tasks::Error::InvalidId | tasks::Error::InvalidPolicy)) => {
                return Ok(response(
                    StatusCode::BAD_REQUEST,
                    json!({"error":error.to_string()}),
                ));
            }
            Err(tasks::Error::Poisoned) => return Err(Error::RegistryUnavailable),
            Err(tasks::Error::NotFound) => unreachable!("registration cannot miss a task"),
        },
    };
    let mut outcome = response(
        StatusCode::OK,
        json!({
            "status":"updated", "task_id":task_id, "permission_count":upsert.permission_count,
            "message":"Task policy updated"
        }),
    );
    outcome.audit = Some(Audit::TaskUpdated {
        task_id,
        permission_count: upsert.permission_count,
    });
    Ok(outcome)
}

/// Adapt Hyper's owned request to the listener's borrowed runtime context.
pub fn route<'a>(
    request: Request<hyper::body::Incoming>,
    token: &'a str,
    context: OperatorContext<'a>,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Response<AdminBody>, Error>> + Send + 'a>,
> {
    Box::pin(async move {
        let audit = context.audit;
        let client_ip = context.client_ip;
        let target = context
            .service_audit
            .as_ref()
            .map(|audit| audit.target.to_owned())
            .unwrap_or_else(|| request.uri().path().to_owned());
        let outcome = respond_with_context(request, token, context).await?;
        let outcome = if let (Some(audit), Some(client_ip)) = (audit, client_ip) {
            outcome
                .submit_audit_with_desktop_confirmation(audit, client_ip, &target)
                .await?
        } else {
            outcome
        };
        Ok(outcome.into_response())
    })
}

#[cfg(all(test, feature = "coord-runtime"))]
mod tests {
    use super::*;

    const TOKEN: &str = "synthetic-operator-fixture";

    #[test]
    fn source_final_segment_parameters_preserve_other_path_bytes() {
        for (target, expected) in [
            ("//health", "/health"),
            ("///health", "/health"),
            ("http://owned.invalid//health", "//health"),
            (
                "///admin/policy/task/a;ignored?unused=yes",
                "/admin/policy/task/a",
            ),
            (
                "//admin/policy/task/a;x/b?unused=yes",
                "/admin/policy/task/a;x/b",
            ),
            (
                "//admin/policy/task/%61;ignored?unused=yes",
                "/admin/policy/task/%61",
            ),
            ("/admin/policy/task/a;ignored", "/admin/policy/task/a"),
            ("/admin/policy/task/a;x/b", "/admin/policy/task/a;x/b"),
            ("/admin/policy/task/;x", "/admin/policy/task/"),
            ("/admin/policy/task/%61;foo", "/admin/policy/task/%61"),
            (
                "http://owned.invalid/admin/policy/task/a;ignored",
                "/admin/policy/task/a",
            ),
            (
                "FTP://owned.invalid/admin/policy/task/a;ignored",
                "/admin/policy/task/a",
            ),
            (
                "custom://owned.invalid/admin/policy/task/a;ignored",
                "/admin/policy/task/a;ignored",
            ),
        ] {
            assert_eq!(path(&target.parse().unwrap()), expected);
        }
    }

    fn request(method: &str, path: &str, body: &[u8]) -> Request<Full<Bytes>> {
        Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .header(header::CONTENT_LENGTH, body.len())
            .body(Full::new(Bytes::copy_from_slice(body)))
            .unwrap()
    }

    async fn body(outcome: Outcome) -> Bytes {
        let response = outcome.into_response();
        let length = response.headers()[header::CONTENT_LENGTH]
            .to_str()
            .unwrap()
            .parse::<usize>()
            .unwrap();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(bytes.len(), length);
        bytes
    }

    fn export_body(receiver: tokio::sync::mpsc::Receiver<ExportEvent>) -> ExportBody {
        ExportBody {
            receiver: Mutex::new(receiver),
            terminal: false,
        }
    }

    #[tokio::test]
    async fn export_body_publishes_eof_only_after_explicit_completion() {
        let (sender, receiver) = tokio::sync::mpsc::channel(2);
        sender
            .send(ExportEvent::Chunk(Frame::data(Bytes::from_static(
                b"complete",
            ))))
            .await
            .unwrap();
        sender.send(ExportEvent::Complete).await.unwrap();
        drop(sender);

        let bytes = export_body(receiver).collect().await.unwrap().to_bytes();
        assert_eq!(bytes, Bytes::from_static(b"complete"));
    }

    #[tokio::test]
    async fn export_body_rejects_producer_disappearance_and_explicit_error() {
        let (sender, receiver) = tokio::sync::mpsc::channel(2);
        sender
            .send(ExportEvent::Chunk(Frame::data(Bytes::from_static(
                b"partial",
            ))))
            .await
            .unwrap();
        drop(sender);
        assert!(matches!(
            export_body(receiver).collect().await,
            Err(Error::TrafficReporting)
        ));

        let (sender, receiver) = tokio::sync::mpsc::channel(2);
        sender
            .send(ExportEvent::Chunk(Frame::data(Bytes::from_static(
                b"partial",
            ))))
            .await
            .unwrap();
        sender
            .send(ExportEvent::Error(Error::TrafficReporting))
            .await
            .unwrap();
        assert!(matches!(
            export_body(receiver).collect().await,
            Err(Error::TrafficReporting)
        ));
    }

    #[tokio::test]
    async fn export_body_drop_closes_the_bounded_producer_channel() {
        let (sender, receiver) = tokio::sync::mpsc::channel(2);
        drop(export_body(receiver));
        assert!(sender.send(ExportEvent::Complete).await.is_err());
    }

    #[tokio::test]
    async fn stats_typed_provider_preserves_actual_source_json_bytes() {
        // This tests the facade boundary against real source response bytes.
        // Shared owner reads and state effects have separate runtime controls.
        let fixture: Value =
            serde_json::from_str(include_str!("../../tests/admin_stats_source.json")).unwrap();
        let registry = Registry::default();
        for row in fixture["rows"].as_array().unwrap() {
            let expected = row["body_text"].as_str().unwrap();
            let document = safeyolo_proxy::circuits::CircuitValue::parse_json(expected).unwrap();
            let sampled = std::sync::atomic::AtomicUsize::new(0);
            let stats = |allocator: bool| {
                assert!(!allocator);
                sampled.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let document = document.clone();
                tokio::task::spawn_blocking(move || document)
            };
            let outcome = respond_with_stats(
                request("GET", "/stats", b""),
                TOKEN,
                &registry,
                None,
                None,
                Some(&stats),
            )
            .await
            .unwrap();
            assert_eq!(outcome.response.status(), StatusCode::OK);
            assert_eq!(
                outcome.response.headers()[header::CONTENT_TYPE],
                "application/json"
            );
            assert_eq!(body(outcome).await, expected, "{}", row["name"]);
            assert_eq!(sampled.load(std::sync::atomic::Ordering::Relaxed), 1);
        }
    }

    #[tokio::test]
    async fn stats_serialization_error_is_terminal_after_the_provider_runs() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("policy.yaml");
        std::fs::write(
            &path,
            "addons:\n  circuit_breaker:\n    failure_threshold: 2001-02-03\n",
        )
        .unwrap();
        let policy = Policy::from_path(&path).unwrap();
        let view = safeyolo_proxy::circuits::CircuitPolicy::circuit_settings(&policy);
        let mut timestamps = safeyolo_proxy::python_json::temporal::TimestampPaths::default();
        timestamps.insert_value(
            &["failure_threshold"],
            view.temporal_value(&["failure_threshold"]).unwrap().clone(),
        );
        let document = safeyolo_proxy::circuits::CircuitValue::from_annotated(
            json!({"failure_threshold":"2001-02-03"}),
            timestamps,
        );
        let sampled = std::sync::atomic::AtomicUsize::new(0);
        let stats = |allocator: bool| {
            assert!(!allocator);
            sampled.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let document = document.clone();
            tokio::task::spawn_blocking(move || document)
        };
        let result = respond_with_stats(
            request("GET", "/stats", b""),
            TOKEN,
            &Registry::default(),
            None,
            None,
            Some(&stats),
        )
        .await;
        assert!(matches!(
            result,
            Err(Error::CircuitOperation(
                safeyolo_proxy::circuits::ErrorKind::Type
            ))
        ));
        assert_eq!(sampled.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn allocator_stats_require_explicit_opt_in_after_authentication() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = AtomicUsize::new(0);
        let samples = AtomicUsize::new(0);
        let stats = |allocator: bool| {
            calls.fetch_add(1, Ordering::Relaxed);
            if allocator {
                samples.fetch_add(1, Ordering::Relaxed);
            }
            tokio::task::spawn_blocking(|| json!({}).into())
        };
        let registry = Registry::default();
        for uri in [
            "/stats",
            "/stats?allocator=false",
            "/stats?allocator=true-ish",
        ] {
            let outcome = respond_with_stats(
                request("GET", uri, b""),
                TOKEN,
                &registry,
                None,
                None,
                Some(&stats),
            )
            .await
            .unwrap();
            assert_eq!(outcome.response.status(), StatusCode::OK);
            assert_eq!(samples.load(Ordering::Relaxed), 0);
        }
        let mut denied = request("GET", "/stats?allocator=true", b"");
        denied.headers_mut().remove(header::AUTHORIZATION);
        let outcome = respond_with_stats(denied, TOKEN, &registry, None, None, Some(&stats))
            .await
            .unwrap();
        assert_eq!(outcome.response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(calls.load(Ordering::Relaxed), 3);
        assert_eq!(samples.load(Ordering::Relaxed), 0);
        let outcome = respond_with_stats(
            request("GET", "/stats?other=1&allocator=true", b""),
            TOKEN,
            &registry,
            None,
            None,
            Some(&stats),
        )
        .await
        .unwrap();
        assert_eq!(outcome.response.status(), StatusCode::OK);
        assert_eq!(calls.load(Ordering::Relaxed), 4);
        assert_eq!(samples.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn stats_task_failure_is_terminal_after_authorized_invocation() {
        let stats = |_| tokio::task::spawn_blocking(|| panic!("owned stats worker failure"));
        let result = respond_with_stats(
            request("GET", "/stats", b""),
            TOKEN,
            &Registry::default(),
            None,
            None,
            Some(&stats),
        )
        .await;
        assert!(matches!(result, Err(Error::StatsReporting)));
    }

    #[tokio::test]
    async fn source_method_auth_and_empty_id_order_do_not_read_body() {
        struct MustNotRead;
        impl Body for MustNotRead {
            type Data = Bytes;
            type Error = std::convert::Infallible;
            fn poll_frame(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>>
            {
                panic!("request body must not be polled");
            }
        }
        let registry = Registry::default();
        for (method, path, token, status, expected) in [
            ("GET", "/health", None, 200, json!({"status":"ok"})),
            ("GET", "//health", None, 200, json!({"status":"ok"})),
            ("GET", "///health", None, 200, json!({"status":"ok"})),
            (
                "GET",
                "http://owned.invalid//health",
                Some(TOKEN),
                404,
                json!({"error":"not found"}),
            ),
            (
                "PUT",
                "/admin/policy/task/",
                None,
                401,
                json!({"error":"Unauthorized","message":"Missing or invalid Bearer token","hint":"Add header: Authorization: Bearer <token>"}),
            ),
            (
                "PUT",
                "/admin/policy/task/",
                Some(TOKEN),
                400,
                json!({"error":"missing task_id"}),
            ),
            (
                "PUT",
                "/unknown",
                Some(TOKEN),
                404,
                json!({"error":"not found"}),
            ),
            (
                "POST",
                "/admin/policy/task/x",
                Some(TOKEN),
                404,
                json!({"error":"not found"}),
            ),
            (
                "DELETE",
                "/admin/policy/task/x",
                Some(TOKEN),
                404,
                json!({"error":"Task policy 'x' not found"}),
            ),
        ] {
            let mut request = Request::builder()
                .method(method)
                .uri(path)
                .header(header::CONTENT_LENGTH, 1);
            if let Some(token) = token {
                request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
            }
            let outcome = respond(request.body(MustNotRead).unwrap(), TOKEN, &registry, None)
                .await
                .unwrap();
            assert_eq!(outcome.status().as_u16(), status);
            assert_eq!(outcome.headers()[header::CONTENT_TYPE], "application/json");
            assert_eq!(outcome.audit().is_some(), status == 401);
            assert_eq!(
                serde_json::from_slice::<Value>(&body(outcome).await).unwrap(),
                expected
            );
        }
        for (method, length) in [("OPTIONS", 360), ("HEAD", 357)] {
            let request = Request::builder()
                .method(method)
                .uri("/health")
                .body(MustNotRead)
                .unwrap();
            let outcome = respond(request, "", &registry, None).await.unwrap();
            assert_eq!(outcome.status(), StatusCode::NOT_IMPLEMENTED);
            assert!(outcome.audit().is_none());
            assert_eq!(
                outcome.headers()[header::CONTENT_LENGTH],
                length.to_string()
            );
            assert_eq!(
                outcome.headers()[header::CONTENT_TYPE],
                "text/html;charset=utf-8"
            );
            let bytes = outcome
                .into_response()
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes();
            if method == "HEAD" {
                assert!(bytes.is_empty());
            } else {
                assert_eq!(bytes.len(), length);
                assert!(
                    std::str::from_utf8(&bytes)
                        .unwrap()
                        .contains("Unsupported method ('OPTIONS').")
                );
            }
        }
    }

    #[tokio::test]
    async fn first_authorization_case_and_ascii_failure_match_operator_source() {
        let registry = Registry::default();
        for (first, second, status) in [
            (format!("Bearer {TOKEN}"), "Bearer wrong".into(), 404),
            ("Bearer wrong".into(), format!("Bearer {TOKEN}"), 401),
            ("Basic fixture".into(), format!("Bearer {TOKEN}"), 401),
            (format!("bearer {TOKEN}"), format!("Bearer {TOKEN}"), 401),
        ] {
            let mut request = request("GET", "/admin/policy/task/absent", b"");
            request.headers_mut().remove(header::AUTHORIZATION);
            request
                .headers_mut()
                .append(header::AUTHORIZATION, first.parse().unwrap());
            request
                .headers_mut()
                .append(header::AUTHORIZATION, second.parse().unwrap());
            assert_eq!(
                respond(request, TOKEN, &registry, None)
                    .await
                    .unwrap()
                    .status()
                    .as_u16(),
                status
            );
        }
        let mut nonascii = request("GET", "/admin/policy/task/absent", b"");
        nonascii.headers_mut().insert(
            header::AUTHORIZATION,
            header::HeaderValue::from_bytes(b"Bearer \xff").unwrap(),
        );
        assert!(matches!(
            respond(nonascii, TOKEN, &registry, None).await,
            Err(Error::AuthenticationEncoding)
        ));
        assert!(matches!(
            respond(
                request("GET", "/admin/policy/task/absent", b""),
                "é",
                &registry,
                None
            )
            .await,
            Err(Error::AuthenticationEncoding)
        ));
        assert_eq!(
            respond(
                request("GET", "/admin/policy/task/absent", b""),
                "",
                &registry,
                None
            )
            .await
            .unwrap()
            .status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn source_raw_roundtrip_replacement_and_invalid_update_use_one_registry() {
        let registry = Registry::default();
        let (raw_put, expected_get) = source_raw_fixture();
        let outcome = respond(
            request(
                "PUT",
                "///admin/policy/task/alpha;ignored?unused=yes",
                raw_put.as_bytes(),
            ),
            TOKEN,
            &registry,
            None,
        )
        .await
        .unwrap();
        assert!(
            matches!(outcome.audit(), Some(Audit::TaskUpdated { task_id, permission_count: 2 }) if task_id == "alpha")
        );
        assert_eq!(body(outcome).await, b"{\n  \"status\": \"updated\",\n  \"task_id\": \"alpha\",\n  \"permission_count\": 2,\n  \"message\": \"Task policy updated\"\n}".as_slice());
        for path in [
            "/admin/policy/task/alpha?agent=forged",
            "/admin/policy/task/alpha;ignored",
            "//admin/policy/task/alpha;ignored?agent=forged",
        ] {
            let mut request = request("GET", path, b"");
            request
                .headers_mut()
                .insert(header::ORIGIN, "http://synthetic.invalid".parse().unwrap());
            request
                .headers_mut()
                .insert("x-safeyolo-agent", "forged".parse().unwrap());
            let outcome = respond(request, TOKEN, &registry, None).await.unwrap();
            assert!(outcome.audit().is_none());
            assert_eq!(body(outcome).await, expected_get.as_bytes());
        }
        let old = registry.get("alpha").unwrap().unwrap();
        let outcome = respond(
            request(
                "PUT",
                "/admin/policy/task/alpha",
                br#"{"policy":{"permissions":false}}"#,
            ),
            TOKEN,
            &registry,
            None,
        )
        .await
        .unwrap();
        assert_eq!(outcome.status(), StatusCode::BAD_REQUEST);
        assert!(outcome.audit().is_none());
        assert!(std::sync::Arc::ptr_eq(
            &old,
            &registry.get("alpha").unwrap().unwrap()
        ));
        let outcome = respond(
            request("PUT", "/admin/policy/task/alpha", br#"{"policy":{}}"#),
            TOKEN,
            &registry,
            None,
        )
        .await
        .unwrap();
        assert!(matches!(
            outcome.audit(),
            Some(Audit::TaskUpdated {
                permission_count: 0,
                ..
            })
        ));
        assert_eq!(registry.count().unwrap(), 1);
        assert_eq!(
            registry.get("alpha").unwrap().unwrap().document(),
            &json!({})
        );
        assert!(old.document().get("unknown").is_some());
        for id in ["alpha/", "%61lpha", "../alpha"] {
            assert_eq!(
                respond(
                    request("GET", &format!("/admin/policy/task/{id}"), b""),
                    TOKEN,
                    &registry,
                    None
                )
                .await
                .unwrap()
                .status(),
                StatusCode::NOT_FOUND
            );
            assert_eq!(
                respond(
                    request(
                        "PUT",
                        &format!("/admin/policy/task/{id}"),
                        br#"{"policy":{}}"#
                    ),
                    TOKEN,
                    &registry,
                    None
                )
                .await
                .unwrap()
                .status(),
                StatusCode::BAD_REQUEST
            );
        }
    }

    #[tokio::test]
    async fn source_body_failures_are_terminal_and_leave_registry_unchanged() {
        let registry = Registry::default();
        registry.upsert("alpha", json!({"retained":true})).unwrap();
        for bytes in [b"null".as_slice(), b"{}", b"false", b"[]", b"0", b"\"\""] {
            let outcome = respond(
                request("PUT", "/admin/policy/task/alpha", bytes),
                TOKEN,
                &registry,
                None,
            )
            .await
            .unwrap();
            assert_eq!(outcome.status(), StatusCode::BAD_REQUEST);
            assert_eq!(
                body(outcome).await,
                b"{\n  \"error\": \"missing request body\"\n}".as_slice()
            );
        }
        for bytes in [b"[1]".as_slice(), b"true", b"1", b"\"truthy\""] {
            assert!(matches!(
                respond(
                    request("PUT", "/admin/policy/task/alpha", bytes),
                    TOKEN,
                    &registry,
                    None
                )
                .await,
                Err(Error::NonObjectBody)
            ));
        }
        for bytes in [b"{".as_slice(), b"\xff"] {
            let outcome = respond(
                request("PUT", "/admin/policy/task/alpha", bytes),
                TOKEN,
                &registry,
                None,
            )
            .await
            .unwrap();
            assert_eq!(outcome.status(), StatusCode::BAD_REQUEST);
            let decoded: Value = serde_json::from_slice(&body(outcome).await).unwrap();
            assert_eq!(decoded["error"], "Malformed JSON in request body");
            assert!(!decoded["detail"].as_str().unwrap().is_empty());
        }
        assert_eq!(
            registry.get("alpha").unwrap().unwrap().document(),
            &json!({"retained":true})
        );
        assert_eq!(registry.count().unwrap(), 1);
    }

    #[tokio::test]
    async fn structural_json_preserves_last_key_and_literal_number_object() {
        let registry = Registry::default();
        let raw = br#"{"policy":{"discarded":true},"policy":{"gateway":{"literal":{"$serde_json::private::Number":"17"}}}}"#;
        let outcome = respond(
            request("PUT", "/admin/policy/task/raw", raw),
            TOKEN,
            &registry,
            None,
        )
        .await
        .unwrap();
        assert_eq!(outcome.status(), StatusCode::OK);
        let retained = registry.get("raw").unwrap().unwrap();
        assert!(retained.document().get("discarded").is_none());
        assert!(retained.document()["gateway"]["literal"].is_object());
        assert_eq!(
            retained.document()["gateway"]["literal"]["$serde_json::private::Number"],
            "17"
        );
    }

    // Source35 results SHA256: 6d86bb348eaf0657690a3221f59c149f47c3fba0c9bf1bc934d8f7279919be35.
    fn source_raw_fixture() -> (&'static str, &'static str) {
        (
            "{\"policy\": {\"metadata\": {\"description\": \"synthetic raw task\", \"task_id\": \"authored-other\"}, \"unknown\": {\"keep\": [\"raw\", \"order\"]}, \"permissions\": [{\"action\": \"network:request\", \"resource\": \"zeta.invalid/*\", \"effect\": \"deny\"}, {\"action\": \"file:read\", \"resource\": \"/workspace/metadata\"}]}}",
            "{\n  \"task_id\": \"alpha\",\n  \"policy\": {\n    \"metadata\": {\n      \"description\": \"synthetic raw task\",\n      \"task_id\": \"authored-other\"\n    },\n    \"unknown\": {\n      \"keep\": [\n        \"raw\",\n        \"order\"\n      ]\n    },\n    \"permissions\": [\n      {\n        \"action\": \"network:request\",\n        \"resource\": \"zeta.invalid/*\",\n        \"effect\": \"deny\"\n      },\n      {\n        \"action\": \"file:read\",\n        \"resource\": \"/workspace/metadata\"\n      }\n    ]\n  }\n}",
        )
    }
}
