//! Reached HTTP traffic hooks and stable, content-free per-exchange facts.
//! Body ownership and validated completion remain with the existing HTTP driver.

use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
};

use hyper::{Request, header};
use zeroize::Zeroizing;

use crate::{
    ConnectionIdentity, RuntimeState,
    circuits::CircuitValue,
    http_content::{self, ContentError},
    request_logger::{self as logger, Error, ErrorKind},
};

struct HookState {
    exchange: logger::Exchange,
    metrics_start: Option<f64>,
    started: Option<f64>,
    requested: bool,
    responded: bool,
}

pub(super) struct Traffic {
    state: RuntimeState,
    hooks: Mutex<HookState>,
    pub(super) method: String,
    pub(super) host: String,
    parsed: Result<super::traffic_url::PrettyUrl, Error>,
    request_parsed: OnceLock<Result<super::traffic_url::PrettyUrl, Error>>,
    request_id: String,
    agent: Option<String>,
    client: Option<Zeroizing<String>>,
    connection_id: Zeroizing<String>,
    memory_encoding: Result<Zeroizing<Vec<u8>>, ContentError>,
    identity: ConnectionIdentity,
    prompt_content: crate::prompt_injection::Content,
    model_request: AtomicBool,
    durable_start: AtomicBool,
    observation: Option<Arc<crate::observations::Application>>,
}

impl Traffic {
    pub(super) fn new<B>(
        state: RuntimeState,
        identity: &ConnectionIdentity,
        request_id: &str,
        request: &Request<B>,
        destination: &super::Destination,
    ) -> Arc<Self> {
        let parsed = project(request, destination);
        let mut exchange = logger::Exchange::new(
            identity.audit_attribution(),
            identity.request_agent().map(str::to_owned),
        );
        exchange.request_scope = state.read().ok().and_then(|runtime| {
            runtime
                .connection_events()
                .as_ref()
                .map(|events| events.request_scope(identity))
        });
        Arc::new(Self {
            state,
            hooks: Mutex::new(HookState {
                exchange,
                metrics_start: None,
                started: None,
                requested: false,
                responded: false,
            }),
            method: request.method().to_string(),
            host: destination.policy_host.clone(),
            parsed,
            request_parsed: OnceLock::new(),
            request_id: request_id.to_owned(),
            agent: identity.request_agent().map(str::to_owned),
            client: identity.source_id().clone().map(Zeroizing::new),
            connection_id: Zeroizing::new(identity.connection_id().to_owned()),
            // MemoryMonitor runs before source header hygiene. Keep this
            // projection even if a Connection nomination later removes it.
            memory_encoding: super::test_context::combined(
                request.headers(),
                header::CONTENT_ENCODING,
            ),
            identity: identity.clone(),
            prompt_content: crate::prompt_injection::Content::from_headers(request.headers()),
            model_request: AtomicBool::new(false),
            durable_start: AtomicBool::new(false),
            observation: request
                .extensions()
                .get::<Arc<crate::observations::Application>>()
                .cloned(),
        })
    }

    pub(super) fn selected_model_request(&self, selected: bool) {
        self.model_request.store(selected, Ordering::Release);
    }

    pub(super) fn prompt_request(&self, content: Option<&[u8]>) {
        self.prompt_content(
            crate::security_indicators::Direction::Request,
            self.prompt_content,
            content,
        );
    }

    pub(super) fn prompt_content(
        &self,
        direction: crate::security_indicators::Direction,
        content_type: crate::prompt_injection::Content,
        content: Option<&[u8]>,
    ) {
        if let Ok(runtime) = self.state.read() {
            crate::prompt_injection::observe(
                &runtime,
                &self.identity,
                &self.request_id,
                &self.host,
                direction,
                content_type,
                content,
                self.model_request.load(Ordering::Acquire),
            );
        } else {
            eprintln!("Prompt-injection sensor runtime unavailable");
        }
    }

    /// The existing request-completion owner calls this once at its reached
    /// hook. Absent source content is zero bytes without decoding the header.
    pub(super) fn memory_request(&self, content: Option<&[u8]>) {
        self.memory_request_measured(content.is_some(), || {
            memory_decoded_size(
                content,
                self.memory_encoding
                    .as_deref()
                    .map(Vec::as_slice)
                    .map_err(|e| *e),
            )
        });
    }

    #[cfg_attr(not(feature = "agent-api"), allow(dead_code))]
    pub(super) fn memory_request_size(
        &self,
        decoded_size: impl FnOnce() -> Result<u64, ContentError>,
    ) {
        self.memory_request_measured(true, decoded_size);
    }

    fn memory_request_measured(
        &self,
        measured: bool,
        decoded_size: impl FnOnce() -> Result<u64, ContentError>,
    ) {
        let runtime = match self.state.read() {
            Ok(runtime) => runtime.clone(),
            Err(_) => {
                report_memory_state();
                return;
            }
        };
        let mut observed_size = None;
        crate::memory_runtime::observe(runtime.memory_monitor().request(
            &self.connection_id,
            &self.host,
            runtime.audit(),
            || {
                let result = decoded_size();
                observed_size = result.ok();
                result
            },
            crate::circuit_runtime::now,
            crate::memory_runtime::sample,
        ));
        if let Some(observation) = &self.observation {
            let transformed = observed_size.is_some()
                && self.memory_encoding.as_deref().is_ok_and(|encoding| {
                    !encoding.is_empty() && !encoding.eq_ignore_ascii_case(b"identity")
                });
            observation.complete(if measured { observed_size } else { None }, transformed);
        }
    }

    /// Call only for a reached, present, non-streamed response. The existing
    /// response owner supplies these guards and prevents duplicate application.
    pub(super) fn memory_response_size(
        &self,
        decoded_size: impl FnOnce() -> Result<u64, ContentError>,
    ) {
        let runtime = match self.state.read() {
            Ok(runtime) => runtime.clone(),
            Err(_) => {
                report_memory_state();
                return;
            }
        };
        crate::memory_runtime::observe(runtime.memory_monitor().response(
            &self.connection_id,
            true,
            false,
            decoded_size,
        ));
    }

    pub(super) fn request_headers<B>(
        &self,
        request: &Request<B>,
        destination: &super::Destination,
    ) {
        let _ = self.request_parsed.set(project(request, destination));
    }

    /// RequestId runs before later request consumers, including a failing one.
    pub(super) fn begin_request(&self) -> f64 {
        let mut hooks = self.hooks.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(started) = hooks.started {
            return started;
        }
        let started = crate::circuit_runtime::now();
        if let Some(agent) = self.agent.as_deref()
            && let Ok(runtime) = self.state.read()
            && let Err(error) = runtime
                .agent_activity()
                .observe(agent, crate::circuit_runtime::now())
        {
            eprintln!("Agent activity observation failed: {error}");
        }
        hooks.started = Some(started);
        started
    }

    pub(super) fn source_metadata_reached(&self) -> bool {
        self.hooks
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .started
            .is_some()
    }

    fn request_facts(&self, started: Option<f64>) -> logger::Request<'_> {
        let parsed = if started.is_some() {
            self.request_parsed.get().unwrap_or(&self.parsed)
        } else {
            &self.parsed
        };
        logger::Request {
            method: &self.method,
            parsed: parsed
                .as_ref()
                .map(|parsed| logger::PrettyUrl {
                    host: &parsed.host,
                    path: &parsed.path,
                })
                .map_err(|error| *error),
            request_id: started.map(|_| self.request_id.as_str()),
            client: self.client.as_deref().map(String::as_str),
        }
    }

    pub(super) async fn persist_request_start(
        &self,
        runtime: &crate::Runtime,
    ) -> Result<(), super::Error> {
        if !runtime.config.audit_log_request_start || self.durable_start.load(Ordering::Acquire) {
            return Ok(());
        }
        let event = {
            let hooks = self.hooks.lock().unwrap_or_else(|e| e.into_inner());
            // The request ID and trusted attribution exist before the body is
            // read. Use the same producer as ordinary request logging.
            logger::request_start_event(&hooks.exchange, &self.request_facts(Some(0.0)))?
        };
        runtime.audit().emit_durable(event).await?;
        self.durable_start.store(true, Ordering::Release);
        Ok(())
    }

    pub(super) fn request(&self, decoded_size: impl FnOnce() -> Result<u64, Error>) -> bool {
        let mut hooks = self.hooks.lock().unwrap_or_else(|error| error.into_inner());
        if hooks.requested {
            return false;
        }
        hooks.requested = true;
        let runtime = match self.state.read() {
            Ok(runtime) => runtime.clone(),
            Err(_) => return report(Err(Error(ErrorKind::Poisoned))),
        };
        let facts = self.request_facts(hooks.started);
        let mut decoded_size = Some(decoded_size);
        let logged = runtime.request_logger().request_with_emit(
            runtime.policy.as_deref(),
            &mut hooks.exchange,
            &facts,
            || decoded_size.take().expect("request size is read once")(),
            runtime.audit(),
            runtime.config.audit_log_request_start && !self.durable_start.load(Ordering::Acquire),
        );
        if let Err(error) = logged {
            return report(Err(error));
        }
        // A persisted start replaces the ordinary request record, but the
        // completed-body hook still validates its size before metrics advance.
        if runtime.config.audit_log_request_start
            && !hooks.exchange.quieted()
            && let Some(decoded_size) = decoded_size
            && let Err(error) = decoded_size()
        {
            return report(Err(error));
        }
        match runtime
            .metrics
            .request(&self.host, crate::circuit_runtime::now)
        {
            Ok(started) => {
                hooks.metrics_start = Some(started);
                false
            }
            Err(error) => report_metrics(error),
        }
    }

    /// The metrics start is installed only after the request logger and
    /// metrics hooks return normally. An evidence-error flag is not this proof.
    pub(super) fn request_hooks_completed(&self) -> bool {
        self.hooks
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .metrics_start
            .is_some()
    }

    pub(super) fn response(
        &self,
        status: u16,
        blocked_by: Option<&CircuitValue>,
        block_reason: Option<&CircuitValue>,
        decoded_size: impl FnOnce() -> Result<u64, Error>,
    ) -> bool {
        let mut hooks = self.hooks.lock().unwrap_or_else(|error| error.into_inner());
        if hooks.responded {
            return false;
        }
        hooks.responded = true;
        let runtime = match self.state.read() {
            Ok(runtime) => runtime.clone(),
            Err(_) => return report(Err(Error(ErrorKind::Poisoned))),
        };
        let emit_healthy =
            runtime.config.audit_log_request_start || runtime.connection_events().is_none();
        let logged = runtime.request_logger().response_with_emit(
            &hooks.exchange,
            &self.request_facts(hooks.started),
            &logger::Response {
                status: Some(status),
                start_time: hooks.started,
                now: crate::circuit_runtime::now(),
                blocked_by,
                block_reason,
                credential_fingerprint: None,
                attribution_quarantined: false,
            },
            decoded_size,
            runtime.audit(),
            emit_healthy,
        );
        if let Err(error) = logged {
            return report(Err(error));
        }
        match runtime.metrics.response(
            &self.host,
            hooks.metrics_start,
            blocked_by,
            Some(status),
            crate::circuit_runtime::now,
        ) {
            Ok(()) => false,
            Err(error) => report_metrics(error),
        }
    }
}

fn project<B>(
    request: &Request<B>,
    destination: &super::Destination,
) -> Result<super::traffic_url::PrettyUrl, Error> {
    (|| {
        let host = super::test_context::combined(request.headers(), header::HOST)
            .map_err(|_| Error(ErrorKind::Compatibility))?;
        let host = std::str::from_utf8(&host).map_err(|_| Error(ErrorKind::Compatibility))?;
        super::traffic_url::project(super::traffic_url::Input {
            scheme: &destination.scheme,
            host: &destination.policy_host,
            port: destination.port,
            path: &destination.path,
            host_header: request.headers().contains_key(header::HOST).then_some(host),
            authority: request.uri().authority().map(|value| value.as_str()),
            http2: request.version() == hyper::Version::HTTP_2,
        })
        .map_err(|error| {
            Error(match error {
                super::traffic_url::Error::Parse => ErrorKind::Value,
                super::traffic_url::Error::Compatibility => ErrorKind::Compatibility,
            })
        })
    })()
}

pub(super) fn decoded_size(
    content: Option<&[u8]>,
    encoding: Result<&[u8], ContentError>,
) -> Result<u64, Error> {
    let Some(content) = content else {
        return Ok(0);
    };
    http_content::decode_prefix_with_size(
        content,
        encoding.map_err(|_| Error(ErrorKind::Decode))?,
        0,
    )
    .map(|decoded| decoded.total_bytes as u64)
    .map_err(|_| Error(ErrorKind::Decode))
}

pub(super) fn memory_decoded_size(
    content: Option<&[u8]>,
    encoding: Result<&[u8], ContentError>,
) -> Result<u64, ContentError> {
    let Some(content) = content else {
        return Ok(0);
    };
    http_content::decode_prefix_with_size(content, encoding?, 0)
        .map(|decoded| decoded.total_bytes as u64)
}

fn report_memory_state() {
    use std::io::Write as _;
    let _ = writeln!(
        std::io::stderr().lock(),
        "Memory monitor runtime state unavailable"
    );
}

fn report(result: Result<(), Error>) -> bool {
    if let Err(error) = result {
        eprintln!("Request logger hook failed: {:?}", error.0);
        matches!(error.0, ErrorKind::Audit | ErrorKind::Poisoned)
    } else {
        false
    }
}

fn report_metrics(error: crate::metrics::Error) -> bool {
    use std::io::Write as _;
    let _ = writeln!(std::io::stderr().lock(), "Metrics hook failed: {error}");
    matches!(error.kind(), crate::metrics::ErrorKind::Poisoned)
}

#[cfg(test)]
fn metrics_stats(runtime: &crate::Runtime) -> serde_json::Value {
    runtime.metrics.get_stats().unwrap().json().unwrap()
}

/// A local API response whose existing request reader crossed parser EOM.
/// Trusted outcome metadata is carried directly, never inferred from headers.
#[derive(Clone)]
pub(super) struct LocalResponse {
    pub(super) traffic: Arc<Traffic>,
    pub(super) size: u64,
    pub(super) blocked_by: Option<CircuitValue>,
    pub(super) block_reason: Option<CircuitValue>,
}
impl LocalResponse {
    pub(super) fn finish(self, status: u16) -> bool {
        self.traffic.response(
            status,
            self.blocked_by.as_ref(),
            self.block_reason.as_ref(),
            || Ok(self.size),
        )
    }
}

/// A head-selected local reply may have a genuinely completed empty request.
/// Do not poll/drain body frames or wait for a missing terminal to create logs.
#[allow(clippy::too_many_arguments)]
pub(super) fn local_reply<B: hyper::body::Body>(
    traffic: Option<&Arc<Traffic>>,
    request: &mut Request<B>,
    reply: &mut hyper::Response<super::Body>,
    blocked_by: Option<serde_json::Value>,
    block_reason: Option<serde_json::Value>,
    destination: &super::Destination,
    hygiene_applied: bool,
    trace: Option<&Arc<crate::request_trace::RequestTrace>>,
) -> Result<(), crate::Error> {
    use hyper::body::Body as _;
    let Some(traffic) = traffic.filter(|_| request.body().is_end_stream()) else {
        return Ok(());
    };
    let Some(size) = reply.body().size_hint().exact() else {
        return Ok(());
    };
    if !matches!(
        super::request_context::Observer::take(request)?.try_result(),
        Some(Ok(()))
    ) {
        return Ok(());
    }
    traffic.memory_request(Some(&[]));
    if !hygiene_applied {
        let mut headers = crate::request_headers::RequestHeaders::take(request)?;
        let hygiene = headers.apply_hygiene(request.headers_mut());
        if let Some(trace) = trace {
            trace.enable(hygiene.trace_requested);
        }
    }
    traffic.request_headers(request, destination);
    let encoding = super::test_context::combined(request.headers(), header::CONTENT_ENCODING);
    traffic.begin_request();
    let failed = traffic.request(|| {
        decoded_size(
            Some(&[]),
            encoding
                .as_deref()
                .map(Vec::as_slice)
                .map_err(|error| *error),
        )
    });
    reply.extensions_mut().insert(LocalResponse {
        traffic: traffic.clone(),
        size,
        blocked_by: blocked_by.map(Into::into),
        block_reason: block_reason.map(Into::into),
    });
    if failed {
        reply
            .headers_mut()
            .insert("x-safeyolo-evidence-error", "true".parse()?);
    }
    Ok(())
}

#[cfg(all(test, feature = "agent-api"))]
mod local_tests;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod upgrade_stats_tests;
