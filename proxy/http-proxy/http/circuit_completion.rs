//! Request and response application effects owned by the HTTP connection driver.
//! Protocol receivers supply completion; this module never reads a body.

use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll},
};

use hyper::{Request, StatusCode};

use super::{request_context::RequestContext, test_context::ResponseCapture};
use crate::{ConnectionIdentity, RuntimeState};

enum Protocol {
    Http1(hyper::ext::ResponseCompletion),
    Http2(h2::ext::ResponseCompletion),
}

impl Protocol {
    fn try_result(&mut self) -> Option<Result<StatusCode, ()>> {
        match self {
            Self::Http1(observer) => observer.try_result().map(|result| result.map_err(|_| ())),
            Self::Http2(observer) => observer.try_result().map(|result| result.map_err(|_| ())),
        }
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<StatusCode, ()>> {
        match self {
            Self::Http1(observer) => Pin::new(observer).poll(cx).map_err(|_| ()),
            Self::Http2(observer) => Pin::new(observer).poll(cx).map_err(|_| ()),
        }
    }
}

struct Observation {
    protocol: Option<Protocol>,
    terminal: Option<Result<StatusCode, ()>>,
    applied: Option<bool>,
    evidence_finished: bool,
    request: Option<RequestContext>,
    request_parser_terminal: Option<bool>,
    request_body_empty: bool,
    request_failed: bool,
    live_error: Option<zeroize::Zeroizing<String>>,
    gateway_lease: Option<crate::grants::GrantLease>,
}

/// Trusted request context and cached application outcomes. Selected response
/// fields and bounded content remain private in the optional capture owner.
pub(super) struct Completion {
    observation: Mutex<Observation>,
    state: RuntimeState,
    identity: ConnectionIdentity,
    request_id: String,
    host: String,
    capture: Option<Arc<ResponseCapture>>,
    recording: Option<Arc<super::flow_recording::Recording>>,
    traffic: Option<Arc<super::traffic::Traffic>>,
    trace: Option<Arc<crate::request_trace::RequestTrace>>,
    gateway_store: Option<crate::grants::Store>,
    docker: Option<super::docker::Operation>,
}

impl Completion {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn register<B>(
        request: &mut Request<B>,
        http2: bool,
        state: RuntimeState,
        identity: ConnectionIdentity,
        request_id: String,
        host: String,
        context: Option<RequestContext>,
        gateway_lease: Option<crate::grants::GrantLease>,
        gateway_store: Option<crate::grants::Store>,
    ) -> Arc<Self> {
        let recording = request
            .extensions_mut()
            .remove::<Arc<super::flow_recording::Recording>>();
        let docker = request
            .extensions_mut()
            .remove::<super::docker::Operation>();
        let request_failed = context
            .as_ref()
            .is_some_and(RequestContext::evidence_failed);
        let traffic = context.as_ref().and_then(RequestContext::traffic);
        let trace = context.as_ref().and_then(RequestContext::trace);
        let capture = context.as_ref().and_then(|context| {
            let provenance = context.response_provenance();
            let traffic = context.traffic();
            (provenance.is_some() || traffic.is_some()).then(|| {
                let mut capture = ResponseCapture::new(
                    state.clone(),
                    provenance,
                    traffic,
                    recording.clone(),
                    trace.clone(),
                );
                capture.attach_live(context.live());
                Arc::new(capture)
            })
        });
        let protocol = match (http2, &capture) {
            (true, Some(capture)) => Protocol::Http2(h2::ext::on_response_complete_with_capture(
                request,
                capture.clone(),
            )),
            (false, Some(capture)) => Protocol::Http1(
                hyper::ext::on_response_complete_with_capture(request, capture.clone()),
            ),
            (true, None) => Protocol::Http2(h2::ext::on_response_complete(request)),
            (false, None) => Protocol::Http1(hyper::ext::on_response_complete(request)),
        };
        let request_parser_terminal = context.as_ref().and_then(RequestContext::parser_terminal);
        let request_body_empty = context
            .as_ref()
            .is_some_and(RequestContext::request_body_empty);
        Arc::new(Self {
            observation: Mutex::new(Observation {
                protocol: Some(protocol),
                terminal: None,
                applied: None,
                evidence_finished: false,
                request: context,
                request_parser_terminal,
                request_body_empty,
                request_failed,
                live_error: None,
                gateway_lease,
            }),
            state,
            identity,
            request_id,
            host,
            capture,
            recording,
            traffic,
            trace,
            gateway_store,
            docker,
        })
    }

    fn lock(&self) -> MutexGuard<'_, Observation> {
        // Terminal application is reserved before calling the runtime helper.
        // If it unwinds, a poisoned observation retains failure and cannot replay
        // the possibly committed circuit mutation.
        self.observation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn apply(&self, observation: &mut Observation, result: Result<StatusCode, ()>) -> bool {
        if let Some(progress) = self
            .recording
            .as_ref()
            .and_then(|recording| recording.progress.get())
        {
            progress.protocol(result.is_ok());
        }
        observation.terminal = Some(result);
        observation.applied = Some(true);
        observation.protocol = None;
        if result.is_err()
            && let Some(operation) = &self.docker
            && let Ok(runtime) = self.state.read()
        {
            operation.interrupted(&runtime, &self.identity, &self.request_id);
        }
        if let Some(lease) = observation.gateway_lease.take() {
            let grant_id = lease.grant().grant_id.clone();
            let outcome = if let Some(store) = self.gateway_store.as_ref()
                && matches!(result, Ok(status) if status.is_success() || (status == StatusCode::SWITCHING_PROTOCOLS && self.docker.is_some()))
            {
                // Consumption is tied to the parser's terminal response
                // completion, after all response bytes have been accepted.
                // A stale lease is intentionally released by Store rather
                // than reviving a replaced approval.
                match store.finish_response(
                    lease,
                    result.ok().map(|status| status.as_u16()),
                    time::OffsetDateTime::now_utc(),
                    crate::native_policy_activation(&self.state, store.policy_path().to_path_buf()),
                ) {
                    Ok(crate::grants::ResponseOutcome::Consumed) => "grant_consumed",
                    Ok(crate::grants::ResponseOutcome::Stale) => "grant_stale",
                    Ok(crate::grants::ResponseOutcome::Retained) => "grant_retained",
                    Err(_) => "grant_completion_error",
                }
            } else {
                drop(lease);
                "grant_retained"
            };
            // Completion outcomes are safe metadata: grant IDs contain no
            // credential material. Recording failure cannot alter the already
            // applied response or release a fail-closed reservation.
            if let Ok(runtime) = self.state.read() {
                let _ = runtime.audit().emit(self.identity.request_event(
                    "gateway.evaluated",
                    crate::audit::Kind::Gateway,
                    &self.request_id,
                    "Gateway request observation",
                    serde_json::json!({
                    "host": self.host,
                    "grant_id": grant_id,
                    "outcome": outcome,
                    "status": result.ok().map(|status| status.as_u16())
                    }),
                ));
            }
        }
        // Non-2xx, reset and downstream cancellation drop the lease and
        // release its reservation through GrantLease's owner.
        if result.is_ok()
            && let Some(capture) = &self.capture
        {
            capture.apply_head();
            capture.completed_content();
        }
        if let Some(capture) = &self.capture {
            let error = observation.live_error.take();
            capture.finish_live(result.is_ok(), error.as_deref().map(String::as_str));
        }
        let circuit = match result {
            Ok(status) => crate::circuit_runtime::completed_response(
                &self.state,
                &self.identity,
                &self.request_id,
                self.traffic
                    .as_ref()
                    .is_some_and(|traffic| traffic.source_metadata_reached()),
                &self.host,
                status.as_u16(),
                self.trace.as_ref(),
            ),
            Err(()) => crate::circuit_runtime::ResponseOutcome::Complete {
                evidence_failed: false,
            },
        };
        let failed = circuit.evidence_failed();
        if matches!(
            circuit,
            crate::circuit_runtime::ResponseOutcome::Exception { .. }
        ) {
            if let Some(capture) = &self.capture {
                capture.skip_response();
            }
            if let Some(recording) = &self.recording {
                recording.skip_response();
            }
            observation.evidence_finished = true;
            observation.applied = Some(failed);
            return failed;
        }
        observation.applied = Some(failed);
        failed
    }

    /// Response delivery, memory accounting and circuit/grant effects do not
    /// wait for an upload. Context and flow evidence need its validated request
    /// metadata, so keep their bounded response capture until that owner ends.
    fn finish_evidence(&self, observation: &mut Observation) {
        let Some(mut failed) = observation.applied else {
            return;
        };
        if observation.evidence_finished || observation.request.is_some() {
            return;
        }
        // An unwinding evidence hook must retain failure without replaying it.
        observation.evidence_finished = true;
        observation.applied = Some(true);
        let success = observation.terminal.is_some_and(|result| result.is_ok());
        if let Some(capture) = &self.capture {
            failed |= capture.finish(success);
        } else if let Some(recording) = &self.recording {
            recording.finish(success, None, false);
        }
        observation.applied = Some(failed);
    }

    /// Observe a latched result without replacing the connection driver's waker.
    /// Some is terminal; true reports an evidence failure after application.
    pub(super) fn try_finish(&self) -> Option<bool> {
        let mut observation = self.lock();
        if observation.applied.is_none()
            && let Some(result) = observation.protocol.as_mut().and_then(Protocol::try_result)
        {
            self.apply(&mut observation, result);
        }
        // Source response() reads currently applied metadata. Do not publish a
        // later request hook ahead of a response completion already observable.
        if let Some(failed) = observation
            .request
            .as_mut()
            .and_then(RequestContext::try_finish)
        {
            observation.request_parser_terminal = observation
                .request
                .as_ref()
                .and_then(RequestContext::parser_terminal);
            observation.request_body_empty = observation
                .request
                .as_ref()
                .is_some_and(RequestContext::request_body_empty);
            observation.request_failed |= failed;
            observation.request = None;
        }
        self.finish_evidence(&mut observation);
        observation
            .applied
            .filter(|_| observation.evidence_finished && observation.request.is_none())
            .map(|failed| failed || observation.request_failed)
    }

    /// Make the parser-owned terminal result available to the downstream body
    /// owner. A body stream can report clean EOF for an H2 NO_ERROR reset;
    /// that EOF is not a validated response completion.
    pub(super) fn response_incomplete(&self) -> bool {
        let _ = self.try_finish();
        self.lock().terminal.is_some_and(|result| result.is_err())
    }

    /// Positive protocol completion is required before trusting response content.
    pub(super) fn response_complete(&self) -> bool {
        let _ = self.try_finish();
        self.lock().terminal.is_some_and(|result| result.is_ok())
    }

    /// Poll with the connection driver's waker and cache application exactly once.
    pub(super) fn poll(&self, cx: &mut Context<'_>) -> Poll<bool> {
        let mut observation = self.lock();
        if observation.applied.is_none()
            && let Poll::Ready(result) = observation
                .protocol
                .as_mut()
                .expect("pending observation has a protocol receiver")
                .poll(cx)
        {
            self.apply(&mut observation, result);
        }
        if let Some(request) = observation.request.as_mut()
            && let Poll::Ready(failed) = request.poll(cx)
        {
            observation.request_parser_terminal = observation
                .request
                .as_ref()
                .and_then(RequestContext::parser_terminal);
            observation.request_body_empty = observation
                .request
                .as_ref()
                .is_some_and(RequestContext::request_body_empty);
            observation.request_failed |= failed;
            observation.request = None;
        }
        self.finish_evidence(&mut observation);
        match observation.applied {
            Some(failed) if observation.evidence_finished && observation.request.is_none() => {
                Poll::Ready(failed || observation.request_failed)
            }
            _ => Poll::Pending,
        }
    }

    /// Run the source header-time streaming decision once, outside parser locks.
    pub(super) fn headers_received(&self) {
        let _observation = self.lock();
        if let Some(capture) = &self.capture {
            capture.apply_head();
        }
    }

    pub(super) fn evidence_failed(&self) -> bool {
        let observation = self.lock();
        observation.request_failed || observation.applied.unwrap_or(false)
    }

    pub(super) fn request_complete(&self) -> bool {
        self.lock().request_parser_terminal == Some(true)
    }

    pub(super) fn request_body_empty(&self) -> bool {
        let _ = self.try_finish();
        let observation = self.lock();
        observation.request_parser_terminal == Some(true) && observation.request_body_empty
    }

    /// END_STREAM is an independent parser result, never an Incoming EOF or a
    /// zero length hint. In particular RST_STREAM(NO_ERROR) is not completion.
    pub(super) fn poll_request_complete(
        &self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), crate::Error>> {
        let mut observation = self.lock();
        if let Some(request) = observation.request.as_mut()
            && let Poll::Ready(failed) = request.poll(cx)
        {
            observation.request_parser_terminal = observation
                .request
                .as_ref()
                .and_then(RequestContext::parser_terminal);
            observation.request_body_empty = observation
                .request
                .as_ref()
                .is_some_and(RequestContext::request_body_empty);
            observation.request_failed |= failed;
            observation.request = None;
        }
        self.finish_evidence(&mut observation);
        match observation.request_parser_terminal {
            Some(true) => Poll::Ready(Ok(())),
            Some(false) => Poll::Ready(Err("request completion aborted".into())),
            None => Poll::Pending,
        }
    }

    /// A reusable connection has a separate observer for each exchange. The
    /// existing teardown guard still owns recording and completion application.
    pub(super) fn observe(self: Arc<Self>) -> impl Future<Output = hyper::Result<()>> + Send {
        let completion = self.clone();
        self.drive(std::future::poll_fn(move |cx| {
            completion.poll(cx).map(|_| Ok(()))
        }))
    }

    /// Construct the teardown owner now, so even an unpolled future has its guard.
    /// Connection errors are returned unchanged; an aborted response has no status.
    pub(super) fn drive<F>(
        self: Arc<Self>,
        connection: F,
    ) -> impl Future<Output = hyper::Result<()>> + Send
    where
        F: Future<Output = hyper::Result<()>> + Send + 'static,
    {
        let driving = Driving {
            completion: self,
            connection: Some(Box::pin(connection)),
        };
        // Registration alone leaves client/parent handshakes unowned. Handoff
        // occurs only once this synchronous teardown guard actually exists.
        if let Some(recording) = &driving.completion.recording {
            recording.defer();
        }
        driving
    }
}

impl Drop for Completion {
    fn drop(&mut self) {
        let _ = self.try_finish();
        let mut observation = self.lock();
        // The last owner cannot finish a still-pending upload. Its unreached
        // request hooks must not discard an independently validated response.
        observation.request = None;
        self.finish_evidence(&mut observation);
    }
}

struct Driving<F> {
    completion: Arc<Completion>,
    connection: Option<Pin<Box<F>>>,
}

impl<F> Driving<F> {
    fn finish(&mut self) {
        let _ = self.completion.try_finish();
        // Connection drop can abort a pending observer. H2's existing receive
        // task may also have latched completion concurrently with this drop.
        drop(self.connection.take());
        let _ = self.completion.try_finish();
    }
}

impl<F> Future for Driving<F>
where
    F: Future<Output = hyper::Result<()>>,
{
    type Output = hyper::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let _ = this.completion.poll(cx);
        let result = this
            .connection
            .as_mut()
            .expect("connection driver polled after completion")
            .as_mut()
            .poll(cx);
        if let Poll::Ready(Err(error)) = &result {
            if let Some(recording) = &this.completion.recording {
                recording.producer_error(error);
            }
            let mut observation = this.completion.lock();
            if observation.applied.is_none() {
                observation.live_error = Some(zeroize::Zeroizing::new(error.to_string()));
            }
        }
        let _ = this.completion.poll(cx);
        if result.is_ready() {
            this.finish();
        }
        result
    }
}

impl<F> Drop for Driving<F> {
    fn drop(&mut self) {
        self.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::RwLock, time::Duration};

    use bytes::Bytes;
    use http_body_util::{BodyExt, Empty};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use serde_json::{Value, json};
    use tempfile::TempDir;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
        sync::oneshot,
        task::JoinHandle,
    };

    const LIMIT: Duration = Duration::from_secs(3);

    struct Fixture {
        directory: TempDir,
        state: RuntimeState,
    }

    impl Fixture {
        fn new(full_sink: bool) -> Self {
            let directory = tempfile::tempdir().unwrap();
            let policy = directory.path().join("policy.json");
            std::fs::write(
                &policy,
                r#"{"addons":{"circuit_breaker":{"failure_threshold":1,"jitter_factor":0}}}"#,
            )
            .unwrap();
            let config = serde_json::from_value(json!({
                "listeners":[],"policy_file":policy,"data_dir":directory.path().join("data"),
                "readiness_file":directory.path().join("ready"),
                "flow_store_enabled": false,
                "audit_log_path": directory.path().join("audit.jsonl"),
                "circuit_breaker_enabled":true,
            }))
            .unwrap();
            let runtime = crate::Runtime::new_with_http(
                config,
                "completion-fixture",
                None,
                None,
                crate::http::handler(),
            )
            .unwrap();
            if full_sink {
                runtime
                    .audit()
                    .wait_for_drain(Duration::from_secs(2))
                    .unwrap();
                runtime.audit().poison_for_test();
            }
            Self {
                directory,
                state: Arc::new(RwLock::new(Arc::new(runtime))),
            }
        }

        fn register(&self, http2: bool) -> (Request<Empty<Bytes>>, Arc<Completion>) {
            let mut request = Request::builder()
                .uri("http://owned.invalid/")
                .body(Empty::new())
                .unwrap();
            let completion = Completion::register(
                &mut request,
                http2,
                self.state.clone(),
                ConnectionIdentity {
                    authorization_principal: None,
                    policy_checks: Vec::new(),
                    ingress_binding: None,
                    run: None,
                    agent_id: "alice".into(),
                    connection_id: "owned-connection".into(),
                    source_id: None,
                },
                "owned-request".into(),
                "owned.invalid".into(),
                None,
                None,
                None,
            );
            (request, completion)
        }

        fn failures(&self) -> Option<Value> {
            self.state
                .read()
                .unwrap()
                .circuits
                .snapshot(crate::circuit_runtime::now())
                .unwrap()["states"]["owned.invalid"]
                .get("failure_count")
                .cloned()
        }

        fn events(&self) -> Vec<Value> {
            assert!(
                self.state
                    .read()
                    .unwrap()
                    .audit
                    .wait_for_drain(LIMIT)
                    .unwrap()
            );
            let path = self.directory.path().join("audit.jsonl");
            if !path.exists() {
                return Vec::new();
            }
            std::fs::read_to_string(path)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .filter(|event: &Value| {
                    event["event"]
                        .as_str()
                        .is_some_and(|name| name.starts_with("ops.circuit_breaker."))
                })
                .collect()
        }

        fn reload_threshold(&self, threshold: u64) {
            let mut state = self.state.write().unwrap();
            let old = state.clone();
            let config = old.config.clone();
            std::fs::write(
                config.policy_file.as_ref().unwrap(),
                json!({"addons":{"circuit_breaker":{"failure_threshold":threshold,"jitter_factor":0}}}).to_string(),
            )
            .unwrap();
            *state = Arc::new(
                crate::Runtime::new_with_http(
                    config,
                    "completion-fixture",
                    Some(&old),
                    None,
                    crate::http::handler(),
                )
                .unwrap(),
            );
        }
    }

    struct Task<T>(JoinHandle<T>);
    impl<T> Drop for Task<T> {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    async fn read_head(peer: &mut DuplexStream) {
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            bytes.push(peer.read_u8().await.unwrap());
        }
    }

    #[tokio::test]
    async fn memory_response_precedes_circuit_and_retains_existing_completion_guards() {
        for (name, wire, expected_bytes, completed, poison) in [
            ("ordinary", b"HTTP/1.1 503 Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody".as_slice(), 4, true, false),
            ("circuit_audit_error", b"HTTP/1.1 503 Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody".as_slice(), 4, true, true),
            ("memory_decode_error", b"HTTP/1.1 503 Unavailable\r\nContent-Length: 3\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\nbad".as_slice(), 0, true, false),
            ("streamed", b"HTTP/1.1 503 Unavailable\r\nContent-Length: 3\r\nContent-Type: text/event-stream\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\nbad".as_slice(), 0, true, false),
            ("aborted", b"HTTP/1.1 503 Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbo".as_slice(), 0, false, false),
        ] {
            let fixture = Fixture::new(false);
            let runtime = fixture.state.read().unwrap().clone();
            runtime.memory_monitor().client_connected("owned-connection", || 0.).unwrap();
            if poison {
                runtime.audit().poison_for_test();
            }
            let identity = ConnectionIdentity {
                authorization_principal: None,
        policy_checks: Vec::new(),
                ingress_binding: None,
                run: None,
                agent_id: "alice".into(), connection_id: "owned-connection".into(), source_id: None,
            };
            let mut request = Request::builder().uri("http://owned.invalid/")
                .body(Empty::<Bytes>::new()).unwrap();
            let destination = super::super::Destination {
            selected_ip: None,
                host: "owned.invalid".into(), policy_host: "owned.invalid".into(), port: 80,
                authority: "owned.invalid:80".into(), uri_authority: "owned.invalid:80".into(),
                scheme: "http".into(), path: "/".into(),
            };
            let traffic = super::super::traffic::Traffic::new(
                fixture.state.clone(), &identity, "owned-request", &request, &destination,
            );
            let capture = Arc::new(ResponseCapture::new(
                fixture.state.clone(), None, Some(traffic.clone()), None, None,
            ));
            // Reuse the actual H1 response capture/completion extension. Only
            // request preparation is absent from this response-owned control.
            let protocol = Protocol::Http1(hyper::ext::on_response_complete_with_capture(
                &mut request, capture.clone(),
            ));
            let completion = Arc::new(Completion {
                docker: None,
                observation: Mutex::new(Observation {
                    protocol: Some(protocol), applied: None, request: None, request_failed: false,
                    evidence_finished: false,
                    request_parser_terminal: None,
                    request_body_empty: false,
                    terminal: None,
                    live_error: None, gateway_lease: None,
                }),
                state: fixture.state.clone(), identity, request_id: "owned-request".into(),
                host: "owned.invalid".into(), capture: Some(capture), recording: None,
                traffic: Some(traffic), trace: None,
                gateway_store: None,
            });
            let (client, mut peer) = tokio::io::duplex(4096);
            let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(client)).await.unwrap();
            let mut driver = Task(tokio::spawn(completion.clone().drive(connection)));
            let response = sender.send_request(request);
            read_head(&mut peer).await;
            peer.write_all(wire).await.unwrap();
            peer.shutdown().await.unwrap();
            let response = tokio::time::timeout(LIMIT, response).await.unwrap().unwrap();
            let body = tokio::time::timeout(LIMIT, response.into_body().collect()).await.unwrap();
            if completed {
                assert_eq!(body.unwrap().to_bytes(), wire.rsplit(|&byte| byte == b'\n').next().unwrap(), "{name}");
            } else {
                assert!(body.is_err(), "{name}");
            }
            let _ = tokio::time::timeout(LIMIT, &mut driver.0).await.unwrap().unwrap();
            // Canonical submission errors keep committed memory bytes and
            // suppress later hooks while marking the evidence failure.
            assert_eq!(completion.try_finish(), Some(poison), "{name}");
            assert_eq!(completion.try_finish(), Some(poison), "{name}");
            let stats = runtime.memory_monitor().get_stats(crate::memory_runtime::sample, || 1.).unwrap().json().unwrap();
            assert_eq!(stats["total_flows"], 0, "response cannot invent request completion");
            assert_eq!(stats["connections"][0]["bytes_received"], expected_bytes, "{name}");
            // The failed canonical submission does not publish the staged
            // circuit state; memory bytes were already committed before it.
            assert_eq!(fixture.failures(), (completed && !poison).then(|| json!(1)), "{name}");
            assert_eq!(runtime.request_logger().stats().unwrap().responses_total, u64::from(completed && !poison), "{name}");
            if !poison {
                assert!(runtime.audit().wait_for_drain(LIMIT).unwrap());
            }
        }
    }

    #[tokio::test]
    async fn actual_h1_driver_applies_completed_status_and_preserves_response() {
        for (name, wire, body, expected_failures) in [
            (
                "empty",
                &b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"[..],
                Some(&b""[..]),
                Some(1),
            ),
            (
                "body",
                &b"HTTP/1.1 503 Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody"
                    [..],
                Some(&b"body"[..]),
                Some(1),
            ),
            (
                "truncated",
                &b"HTTP/1.1 503 Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbo"[..],
                None,
                None,
            ),
        ] {
            let fixture = Fixture::new(false);
            let (client, mut peer) = tokio::io::duplex(4096);
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(client))
                    .await
                    .unwrap();
            let (request, completion) = fixture.register(false);
            assert_eq!(completion.try_finish(), None);
            let mut driver = Task(tokio::spawn(completion.clone().drive(connection)));
            let response = sender.send_request(request);
            read_head(&mut peer).await;
            peer.write_all(wire).await.unwrap();
            peer.shutdown().await.unwrap();
            if name == "empty" {
                // The application owner observes completion before the response
                // future is consumed, including a body that is never polled.
                let _ = tokio::time::timeout(LIMIT, &mut driver.0)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(completion.try_finish(), Some(false));
                assert_eq!(fixture.failures(), Some(json!(1)));
            }
            let response = tokio::time::timeout(LIMIT, response)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            let result = tokio::time::timeout(LIMIT, response.into_body().collect())
                .await
                .unwrap();
            if let Some(expected) = body {
                assert_eq!(result.unwrap().to_bytes(), expected, "{name}");
            } else {
                assert!(result.is_err(), "{name}");
            }
            if name != "empty" {
                let _ = tokio::time::timeout(LIMIT, &mut driver.0)
                    .await
                    .unwrap()
                    .unwrap();
            }
            assert_eq!(completion.try_finish(), Some(false));
            assert_eq!(
                fixture.failures(),
                expected_failures.map(|count| json!(count)),
                "{name}"
            );
            assert_eq!(
                fixture.events().len(),
                usize::from(expected_failures.is_some())
            );
        }
    }

    #[tokio::test]
    async fn downstream_release_synchronizes_completion_without_recursive_progress_lock() {
        for complete in [true, false] {
            let fixture = Fixture::new(false);
            let runtime = fixture.state.read().unwrap().clone();
            let (request, mut completion) = fixture.register(false);
            let recording = super::super::flow_recording::Recording::new(
                runtime.flow_recorder().clone(),
                completion.identity.clone(),
                completion.request_id.clone(),
                false,
            );
            let progress = super::super::response_progress::Progress::new(
                runtime.connection_events().as_ref().unwrap().clone(),
                &completion.identity,
                &completion.request_id,
                503,
            );
            assert!(recording.progress.set(progress.clone()).is_ok());
            Arc::get_mut(&mut completion).unwrap().recording = Some(recording.clone());

            let body = if complete {
                let (client, mut peer) = tokio::io::duplex(4096);
                let (mut sender, connection) =
                    hyper::client::conn::http1::handshake(TokioIo::new(client))
                        .await
                        .unwrap();
                // Latch parser completion without applying it through Completion.
                let mut driver = Task(tokio::spawn(connection));
                let response = sender.send_request(request);
                tokio::time::timeout(LIMIT, read_head(&mut peer))
                    .await
                    .unwrap();
                peer.write_all(
                    b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
                peer.shutdown().await.unwrap();
                let response = tokio::time::timeout(LIMIT, response)
                    .await
                    .unwrap()
                    .unwrap();
                tokio::time::timeout(LIMIT, &mut driver.0)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                response.into_body().map_err(Into::into).boxed()
            } else {
                // Dropping an unsent request latches an aborted protocol result.
                drop(request);
                super::super::full(Bytes::new())
            };
            assert!(completion.lock().terminal.is_none());
            let body = progress.downstream(
                super::super::UpstreamBody {
                    body,
                    _connection: super::super::HttpTask::unobserved(
                        tokio::spawn(async {}).abort_handle(),
                    ),
                    completion: Some(completion.clone()),
                    incomplete_reported: false,
                    live: None,
                }
                .boxed(),
                503,
            );
            // A synchronous mutex deadlock cannot be bounded by a Tokio timeout.
            let (sent, received) = std::sync::mpsc::channel();
            let release = std::thread::spawn(move || {
                drop(body);
                sent.send(()).unwrap();
            });
            received
                .recv_timeout(LIMIT)
                .expect("body release must finish");
            release.join().unwrap();
            assert_eq!(
                completion.lock().terminal,
                Some(if complete {
                    Ok(StatusCode::SERVICE_UNAVAILABLE)
                } else {
                    Err(())
                })
            );
            assert_eq!(completion.try_finish(), Some(false));
            assert_eq!(completion.try_finish(), Some(false));
            assert_eq!(fixture.failures(), complete.then(|| json!(1)));
            assert_eq!(fixture.events().len(), usize::from(complete));
            drop(completion);
            drop(recording);
            drop(progress);
            assert!(runtime.audit().wait_for_drain(LIMIT).unwrap());
            let rows =
                std::fs::read_to_string(fixture.directory.path().join("audit.jsonl")).unwrap();
            let terminal = rows
                .lines()
                .map(|line| serde_json::from_str::<Value>(line).unwrap())
                .find(|row| row["event"] == "traffic.response_progress")
                .unwrap();
            assert_eq!(terminal["details"]["phase"], "terminal");
            assert_eq!(
                terminal["details"]["upstream_protocol"],
                if complete { "complete" } else { "aborted" }
            );
            assert_eq!(
                terminal["details"]["downstream_body"],
                if complete {
                    "complete"
                } else {
                    "released_before_eof"
                }
            );
        }
    }

    async fn drive_gateway_lease(
        fixture: &Fixture,
        store: crate::grants::Store,
        lease: crate::grants::GrantLease,
        wire: &[u8],
    ) -> StatusCode {
        let (client, mut peer) = tokio::io::duplex(4096);
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(client))
            .await
            .unwrap();
        let mut request = Request::builder()
            .uri("http://owned.invalid/")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let completion = Completion::register(
            &mut request,
            false,
            fixture.state.clone(),
            ConnectionIdentity {
                authorization_principal: None,
                policy_checks: Vec::new(),
                ingress_binding: None,
                run: None,
                agent_id: "alice".into(),
                connection_id: "owned-connection".into(),
                source_id: None,
            },
            "owned-request".into(),
            "owned.invalid".into(),
            None,
            Some(lease),
            Some(store),
        );
        let mut driver = Task(tokio::spawn(completion.clone().drive(connection)));
        let response = sender.send_request(request);
        read_head(&mut peer).await;
        peer.write_all(wire).await.unwrap();
        peer.shutdown().await.unwrap();
        let response = tokio::time::timeout(LIMIT, response)
            .await
            .unwrap()
            .unwrap();
        let status = response.status();
        response.into_body().collect().await.unwrap();
        let _ = tokio::time::timeout(LIMIT, &mut driver.0)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(completion.try_finish(), Some(false));
        status
    }

    #[tokio::test]
    async fn actual_h1_completion_consumes_real_once_lease_only_after_2xx_terminal() {
        let fixture = Fixture::new(false);
        let directory = tempfile::tempdir().unwrap();
        let policy = directory.path().join("policy.toml");
        std::fs::write(&policy, "[agents.alice]\n").unwrap();
        let store = crate::grants::Store::open(&policy, time::OffsetDateTime::now_utc()).unwrap();
        let request = crate::grants::GrantRequest {
            agent: "alice".into(),
            service: "mail".into(),
            method: "GET".into(),
            path: "/v1/send".into(),
            scope: crate::grants::GrantScope::Once,
        };
        store
            .add_grant(request, time::OffsetDateTime::now_utc(), |_, _, _| Ok(()))
            .unwrap();
        // Response completion must publish to the runtime that owns this store.
        {
            let mut current = fixture.state.write().unwrap();
            let source = std::fs::read_to_string(&policy).unwrap();
            let candidate = current
                .policy
                .as_ref()
                .unwrap()
                .reload_native_source(&source, &policy)
                .unwrap();
            let mut runtime = crate::prepare_policy_runtime(&current, candidate).unwrap();
            runtime.config.policy_file = Some(policy.clone());
            runtime.install_grants_for_test(store.clone()).unwrap();
            *current = Arc::new(runtime);
        }
        let lease = store
            .check_grant(
                crate::grants::RequestScope {
                    agent: "alice",
                    service: "mail",
                    method: "GET",
                    path: "/v1/send",
                },
                time::OffsetDateTime::now_utc(),
            )
            .unwrap()
            .unwrap();
        let status = drive_gateway_lease(
            &fixture,
            store.clone(),
            lease,
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno",
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            store
                .list_grants(time::OffsetDateTime::now_utc())
                .unwrap()
                .len(),
            1
        );

        let lease = store
            .check_grant(
                crate::grants::RequestScope {
                    agent: "alice",
                    service: "mail",
                    method: "GET",
                    path: "/v1/send",
                },
                time::OffsetDateTime::now_utc(),
            )
            .unwrap()
            .unwrap();
        let status = drive_gateway_lease(
            &fixture,
            store.clone(),
            lease,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            store
                .list_grants(time::OffsetDateTime::now_utc())
                .unwrap()
                .is_empty()
        );
        let current = fixture.state.read().unwrap().clone();
        assert!(
            store
                .published_and_session_grants(current.gateway_grant_view().as_ref().unwrap())
                .unwrap()
                .is_empty(),
            "successful HTTP completion must publish the consumed grant view"
        );
        let saved = std::fs::read_to_string(&policy).unwrap();
        assert_eq!(
            current.policy.as_ref().unwrap().native_source_text(),
            Some(saved.as_str()),
            "successful HTTP completion must publish the saved policy"
        );
    }

    #[tokio::test]
    async fn actual_h1_completion_keeps_new_reservation_when_old_lease_finishes_stale() {
        let fixture = Fixture::new(false);
        let directory = tempfile::tempdir().unwrap();
        let policy = directory.path().join("policy.toml");
        std::fs::write(&policy, "[agents.alice]\n").unwrap();
        let store = crate::grants::Store::open(&policy, time::OffsetDateTime::now_utc()).unwrap();
        let request = || crate::grants::GrantRequest {
            agent: "alice".into(),
            service: "mail".into(),
            method: "GET".into(),
            path: "/v1/send".into(),
            scope: crate::grants::GrantScope::Once,
        };
        store
            .add_grant(request(), time::OffsetDateTime::now_utc(), |_, _, _| Ok(()))
            .unwrap();
        let old = store
            .check_grant(
                crate::grants::RequestScope {
                    agent: "alice",
                    service: "mail",
                    method: "GET",
                    path: "/v1/send",
                },
                time::OffsetDateTime::now_utc(),
            )
            .unwrap()
            .unwrap();
        let old_id = old.grant().grant_id.clone();
        assert!(
            store
                .revoke_grant(
                    "alice",
                    &old_id,
                    time::OffsetDateTime::now_utc(),
                    |_, _, _| Ok(())
                )
                .unwrap()
        );
        store
            .add_grant(request(), time::OffsetDateTime::now_utc(), |_, _, _| Ok(()))
            .unwrap();
        let current = store
            .check_grant(
                crate::grants::RequestScope {
                    agent: "alice",
                    service: "mail",
                    method: "GET",
                    path: "/v1/send",
                },
                time::OffsetDateTime::now_utc(),
            )
            .unwrap()
            .unwrap();

        let status = drive_gateway_lease(
            &fixture,
            store.clone(),
            old,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            store
                .check_grant(
                    crate::grants::RequestScope {
                        agent: "alice",
                        service: "mail",
                        method: "GET",
                        path: "/v1/send",
                    },
                    time::OffsetDateTime::now_utc()
                )
                .unwrap()
                .is_none(),
            "the replacement reservation remains held after stale completion"
        );
        assert_eq!(
            store
                .finish_response(
                    current,
                    Some(200),
                    time::OffsetDateTime::now_utc(),
                    |_, _, _| Ok(())
                )
                .unwrap(),
            crate::grants::ResponseOutcome::Consumed
        );
        assert!(
            store
                .list_grants(time::OffsetDateTime::now_utc())
                .unwrap()
                .is_empty()
        );
    }

    fn h2_frame(kind: u8, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut bytes = vec![
            (payload.len() >> 16) as u8,
            (payload.len() >> 8) as u8,
            payload.len() as u8,
            kind,
            flags,
            0,
            0,
            0,
            if kind == 4 || kind == 6 { 0 } else { 1 },
        ];
        bytes.extend_from_slice(payload);
        bytes
    }

    async fn read_h2(peer: &mut DuplexStream) -> (u8, u8, Vec<u8>) {
        let mut header = [0_u8; 9];
        peer.read_exact(&mut header).await.unwrap();
        let length =
            ((header[0] as usize) << 16) | ((header[1] as usize) << 8) | header[2] as usize;
        let mut payload = vec![0; length];
        peer.read_exact(&mut payload).await.unwrap();
        (header[3], header[4], payload)
    }

    fn h2_peer(mut peer: DuplexStream, terminal: &str) -> (Task<()>, oneshot::Receiver<()>) {
        let (ready, receiver) = oneshot::channel();
        let terminal = match terminal {
            "reset" => h2_frame(3, 0, &0_u32.to_be_bytes()),
            "partial" => h2_frame(0, 0, b"body"),
            "complete" => h2_frame(0, 1, b"body"),
            "partial_reset" => {
                let mut frames = h2_frame(0, 0, b"body");
                frames.extend_from_slice(&h2_frame(3, 0, &0_u32.to_be_bytes()));
                frames
            }
            _ => panic!("unknown owned H2 fixture"),
        };
        let task = tokio::spawn(async move {
            let mut preface = [0_u8; 24];
            peer.read_exact(&mut preface).await.unwrap();
            assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
            peer.write_all(&h2_frame(4, 0, &[])).await.unwrap();
            loop {
                let (kind, flags, _) = read_h2(&mut peer).await;
                if kind == 4 && flags == 0 {
                    peer.write_all(&h2_frame(4, 1, &[])).await.unwrap();
                }
                if kind == 1 {
                    break;
                }
            }
            // Literal :status 503. The test owns only protocol bytes; the
            // production parser remains responsible for validation.
            peer.write_all(&h2_frame(1, 4, b"\x08\x03\x35\x30\x33"))
                .await
                .unwrap();
            peer.write_all(&terminal).await.unwrap();
            peer.write_all(&h2_frame(6, 0, b"barrier!")).await.unwrap();
            loop {
                let (kind, flags, payload) = read_h2(&mut peer).await;
                if kind == 6 && flags == 1 && payload == b"barrier!" {
                    break;
                }
            }
            let _ = ready.send(());
            // Keep the transport live while the test controls driver teardown.
            std::future::pending::<()>().await;
        });
        (Task(task), receiver)
    }

    async fn wait_for_completion(completion: &Completion) -> Option<bool> {
        tokio::time::timeout(LIMIT, async {
            loop {
                if let Some(observed) = completion.try_finish() {
                    break Some(observed);
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("completion observer reached a terminal result")
    }

    #[tokio::test]
    async fn actual_h2_latched_unread_response_survives_unpolled_driver_drop_once() {
        for mode in [
            "unpolled_drop",
            "concurrent_finish",
            "no_error",
            "current_runtime",
        ] {
            let fixture = Fixture::new(false);
            let (client, peer) = tokio::io::duplex(4096);
            let (mut sender, connection) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client))
                    .await
                    .unwrap();
            let (request, completion) = fixture.register(true);
            let response = sender.send_request(request);
            if mode == "current_runtime" {
                fixture.reload_threshold(2);
            }
            let (_peer, mut barrier) = h2_peer(
                peer,
                if mode == "no_error" {
                    "reset"
                } else {
                    "complete"
                },
            );
            let mut connection = Box::pin(connection);
            tokio::time::timeout(
                LIMIT,
                std::future::poll_fn(|cx| {
                    assert!(
                        connection.as_mut().poll(cx).is_pending(),
                        "owned H2 transport remains live"
                    );
                    Pin::new(&mut barrier).poll(cx)
                }),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(
                fixture.failures(),
                None,
                "the bare Hyper driver does not apply circuits"
            );
            if mode == "concurrent_finish" {
                std::thread::scope(|scope| {
                    for _ in 0..4 {
                        let completion = completion.clone();
                        scope.spawn(move || assert_eq!(completion.try_finish(), Some(false)));
                    }
                });
            }
            // Constructing drive installs its guard synchronously. Dropping it
            // before its first poll must still apply the already latched status.
            drop(completion.clone().drive(connection));
            assert_eq!(completion.try_finish(), Some(false));
            let expected = if mode == "no_error" {
                None
            } else {
                Some(json!(1))
            };
            assert_eq!(fixture.failures(), expected, "{mode}");
            assert_eq!(
                fixture.events().len(),
                usize::from(mode != "no_error" && mode != "current_runtime")
            );
            if mode != "no_error" {
                let response = response.await.unwrap();
                assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
                assert_eq!(
                    response.into_body().collect().await.unwrap().to_bytes(),
                    "body",
                    "validated final DATA remained available"
                );
            } else {
                drop(response);
            }
        }
    }

    #[tokio::test]
    async fn actual_h2_live_driver_distinguishes_unread_completion_from_body_cancellation() {
        for terminal in ["complete", "partial", "partial_reset"] {
            let fixture = Fixture::new(false);
            let (client, peer) = tokio::io::duplex(4096);
            let (mut sender, connection) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client))
                    .await
                    .unwrap();
            let (request, completion) = fixture.register(true);
            let response = sender.send_request(request);
            let (_peer, barrier) = h2_peer(peer, terminal);
            let driver = Task(tokio::spawn(completion.clone().drive(connection)));
            tokio::time::timeout(LIMIT, barrier).await.unwrap().unwrap();
            // Poll the owner directly so this assertion does not depend on the
            // relative scheduling of the already-woken connection driver.
            let observed = if terminal == "partial" {
                // A response with neither END_STREAM nor reset is still
                // pending until dropping its body cancels the stream.
                completion.try_finish()
            } else {
                // The peer barrier only proves that the frames were accepted
                // by the connection; the driver may publish the observer on
                // its next poll. Wait for that terminal state explicitly.
                wait_for_completion(&completion).await
            };
            assert_eq!(observed, (terminal != "partial").then_some(false));
            let response = tokio::time::timeout(LIMIT, response)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            // Body drop aborts incomplete reception. A previously latched END_STREAM
            // remains successful even though none of its buffered body was read.
            drop(response);
            assert_eq!(wait_for_completion(&completion).await, Some(false));
            drop(driver);
            assert_eq!(
                fixture.failures(),
                (terminal == "complete").then(|| json!(1)),
                "{terminal}"
            );
            assert_eq!(fixture.events().len(), usize::from(terminal == "complete"));
        }
    }

    async fn drive_h2_gateway_lease(
        fixture: &Fixture,
        store: crate::grants::Store,
        lease: crate::grants::GrantLease,
        terminal: &str,
    ) -> StatusCode {
        let (client, peer) = tokio::io::duplex(4096);
        let (mut sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client))
                .await
                .unwrap();
        let mut request = Request::builder()
            .uri("http://owned.invalid/")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let completion = Completion::register(
            &mut request,
            true,
            fixture.state.clone(),
            ConnectionIdentity {
                authorization_principal: None,
                policy_checks: Vec::new(),
                ingress_binding: None,
                run: None,
                agent_id: "alice".into(),
                connection_id: "owned-connection".into(),
                source_id: None,
            },
            "owned-request".into(),
            "owned.invalid".into(),
            None,
            Some(lease),
            Some(store),
        );
        let driver = Task(tokio::spawn(completion.clone().drive(connection)));
        let response = sender.send_request(request);
        let (_peer, barrier) = h2_peer(peer, terminal);
        tokio::time::timeout(LIMIT, barrier).await.unwrap().unwrap();
        let response = tokio::time::timeout(LIMIT, response)
            .await
            .unwrap()
            .unwrap();
        let status = response.status();
        if terminal == "partial" {
            // A response without END_STREAM is completed by downstream body
            // cancellation. The cancellation is an aborted result, even
            // though the peer already delivered a valid response head.
            drop(response);
        } else {
            let body = tokio::time::timeout(LIMIT, response.into_body().collect())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(body.to_bytes(), Bytes::from_static(b"body"), "{terminal}");
        }
        assert_eq!(
            wait_for_completion(&completion).await,
            Some(false),
            "{terminal}"
        );
        drop(driver);
        status
    }

    #[tokio::test]
    async fn actual_h2_terminal_outcomes_release_once_grants_once_and_count_only_complete() {
        for terminal in ["complete", "partial_reset", "partial"] {
            let fixture = Fixture::new(false);
            let directory = tempfile::tempdir().unwrap();
            let policy = directory.path().join("policy.toml");
            std::fs::write(&policy, "[agents.alice]\n").unwrap();
            let store =
                crate::grants::Store::open(&policy, time::OffsetDateTime::now_utc()).unwrap();
            store
                .add_grant(
                    crate::grants::GrantRequest {
                        agent: "alice".into(),
                        service: "mail".into(),
                        method: "GET".into(),
                        path: "/v1/send".into(),
                        scope: crate::grants::GrantScope::Once,
                    },
                    time::OffsetDateTime::now_utc(),
                    |_, _, _| Ok(()),
                )
                .unwrap();
            let lease = store
                .check_grant(
                    crate::grants::RequestScope {
                        agent: "alice",
                        service: "mail",
                        method: "GET",
                        path: "/v1/send",
                    },
                    time::OffsetDateTime::now_utc(),
                )
                .unwrap()
                .unwrap();

            let status = drive_h2_gateway_lease(&fixture, store.clone(), lease, terminal).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{terminal}");
            assert_eq!(
                store
                    .list_grants(time::OffsetDateTime::now_utc())
                    .unwrap()
                    .len(),
                1,
                "an H2 503, reset, or cancellation releases the once grant"
            );
            let complete = terminal == "complete";
            assert_eq!(fixture.failures(), complete.then(|| json!(1)), "{terminal}");
            assert_eq!(fixture.events().len(), usize::from(complete), "{terminal}");
            let gateway =
                std::fs::read_to_string(fixture.directory.path().join("audit.jsonl")).unwrap();
            assert_eq!(
                gateway
                    .lines()
                    .filter(|line| serde_json::from_str::<Value>(line).unwrap()["event"]
                        == "gateway.evaluated")
                    .count(),
                1
            );
            assert!(gateway.lines().any(
                |line| serde_json::from_str::<Value>(line).unwrap()["details"]["outcome"]
                    == "grant_retained"
            ));
        }
    }

    /// Non-normative D54 observation: bare Hyper maps a partial response's
    /// RST_STREAM(NO_ERROR) to clean StreamEnded. The full proxy gate requires
    /// an explicit downstream failure for this unresolved behavior.
    #[ignore = "bare Hyper clean StreamEnded is the unresolved D54 defect; use the full proxy gate"]
    #[tokio::test]
    async fn actual_h2_partial_data_reset_is_incomplete_while_same_prefix_completes() {
        for terminal in ["partial_reset", "complete"] {
            let fixture = Fixture::new(false);
            let (client, peer) = tokio::io::duplex(4096);
            let (mut sender, connection) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client))
                    .await
                    .unwrap();
            let (request, completion) = fixture.register(true);
            let response = sender.send_request(request);
            let (_peer, barrier) = h2_peer(peer, terminal);
            let driver = Task(tokio::spawn(completion.clone().drive(connection)));
            tokio::time::timeout(LIMIT, barrier).await.unwrap().unwrap();

            let response = tokio::time::timeout(LIMIT, response)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            let mut body = response.into_body();
            let first = tokio::time::timeout(LIMIT, body.frame())
                .await
                .unwrap()
                .expect("the shared DATA prefix is delivered")
                .expect("the shared DATA prefix is valid");
            assert_eq!(first.into_data().unwrap(), Bytes::from_static(b"body"));
            // Hyper deliberately maps RST_STREAM(NO_ERROR) to a clean
            // StreamEnded body. The completion observer remains the authority
            // that distinguishes this from validated EOM.
            assert!(body.frame().await.is_none(), "{terminal} body ended");

            // Both cases have a 503 head and the same DATA prefix. Only the
            // END_STREAM control is a validated terminal response, so the
            // reset path cannot count as a circuit failure.
            assert_eq!(completion.try_finish(), Some(false), "{terminal}");
            drop(body);
            drop(driver);
            assert_eq!(
                fixture.failures(),
                (terminal == "complete").then(|| json!(1)),
                "{terminal}"
            );
            assert_eq!(fixture.events().len(), usize::from(terminal == "complete"));
        }
    }

    #[tokio::test]
    async fn queued_request_and_unpolled_connection_drop_abort_without_circuit_effects() {
        let fixture = Fixture::new(false);
        let (client, _peer) = tokio::io::duplex(4096);
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(client))
            .await
            .unwrap();
        let (request, completion) = fixture.register(false);
        let response = sender.send_request(request);
        drop(response);
        drop(completion.clone().drive(connection));
        assert_eq!(completion.try_finish(), Some(false));
        assert_eq!(fixture.failures(), None);
        assert!(fixture.events().is_empty());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn evidence_failure_is_cached_after_mutation_and_does_not_change_body() {
        let fixture = Fixture::new(true);
        let (client, mut peer) = tokio::io::duplex(4096);
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(client))
            .await
            .unwrap();
        let (request, completion) = fixture.register(false);
        let mut driver = Task(tokio::spawn(completion.clone().drive(connection)));
        let response = sender.send_request(request);
        read_head(&mut peer).await;
        peer.write_all(
            b"HTTP/1.1 503 Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
        )
        .await
        .unwrap();
        peer.shutdown().await.unwrap();
        let response = tokio::time::timeout(LIMIT, response)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "body"
        );
        let _ = tokio::time::timeout(LIMIT, &mut driver.0)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(completion.try_finish(), Some(true));
        assert_eq!(completion.try_finish(), Some(true));
        assert_eq!(
            fixture.failures(),
            None,
            "the failed audit did not publish a new host state"
        );
        let counters = fixture
            .state
            .read()
            .unwrap()
            .circuits
            .stats_document(
                true,
                crate::circuit_runtime::now(),
                &mut rand::random::<f64>,
            )
            .unwrap()
            .value
            .json()
            .unwrap();
        assert_eq!(
            counters["opens_total"], 1,
            "the reached open counter must not roll back or replay"
        );
    }
}
