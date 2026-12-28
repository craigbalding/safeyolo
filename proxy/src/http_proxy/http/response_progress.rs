//! Request-scoped body movement. These counters never inspect frame contents.
use super::{Body, Bytes, Error, Frame, HttpBody, SizeHint};
use crate::{ConnectionIdentity, audit, connection_events::ConnectionEvents};
use http_body_util::BodyExt;
use serde_json::json;
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::{Duration, Instant},
};

const QUIET: Duration = Duration::from_secs(5);

#[derive(Default)]
struct State {
    first_ms: Option<u64>,
    last_ms: Option<u64>,
    upstream_bytes: u64,
    downstream_bytes: u64,
    protocol: Option<bool>,
    downstream: Option<&'static str>,
    prepared_status: Option<u16>,
    reported_quiet: bool,
}

pub(super) struct Progress {
    events: Arc<ConnectionEvents>,
    identity: ConnectionIdentity,
    request_id: String,
    upstream_status: u16,
    headers_unix_ms: i64,
    started: Instant,
    always_emit_terminal: bool,
    state: Mutex<State>,
}

impl Progress {
    #[cfg(test)]
    pub(super) fn new(
        events: Arc<ConnectionEvents>,
        identity: &ConnectionIdentity,
        request_id: &str,
        status: u16,
    ) -> Arc<Self> {
        Self::new_with_mode(events, identity, request_id, status, false)
    }

    pub(super) fn new_with_mode(
        events: Arc<ConnectionEvents>,
        identity: &ConnectionIdentity,
        request_id: &str,
        status: u16,
        always_emit_terminal: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            events,
            identity: identity.clone(),
            request_id: request_id.into(),
            upstream_status: status,
            headers_unix_ms: (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000)
                as i64,
            started: Instant::now(),
            always_emit_terminal,
            state: Mutex::new(State::default()),
        })
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn protocol(&self, complete: bool) {
        self.state().protocol = Some(complete);
    }

    pub(super) fn upstream(self: &Arc<Self>, body: Body) -> Body {
        ObservedBody::wrap(self, body, true)
    }

    pub(super) fn downstream(self: &Arc<Self>, body: Body, status: u16) -> Body {
        {
            let mut s = self.state();
            s.prepared_status = Some(status);
            s.downstream = Some("in_progress");
        }
        ObservedBody::wrap(self, body, false)
    }

    pub(super) fn terminal_details(&self) -> serde_json::Value {
        let scope = self.events.request_scope(&self.identity);
        let mut details = self.details("terminal");
        details["instance_id"] = json!(scope.instance_id);
        details["runtime_id"] = json!(scope.runtime_id);
        details
    }

    fn details(&self, phase: &'static str) -> serde_json::Value {
        let s = self.state();
        let elapsed = self.started.elapsed().as_millis() as u64;
        json!({
            "phase":phase, "client_connection_id":self.identity.connection_id(),
            "upstream_status":self.upstream_status, "prepared_status":s.prepared_status,
            "headers_unix_ms":self.headers_unix_ms, "first_data_ms":s.first_ms, "last_data_ms":s.last_ms,
            "elapsed_ms":elapsed, "last_progress_age_ms":elapsed.saturating_sub(s.last_ms.unwrap_or(0)),
            "upstream_body_bytes":s.upstream_bytes, "downstream_body_bytes":s.downstream_bytes,
            "upstream_protocol":match s.protocol {Some(true)=>"complete",Some(false)=>"aborted",None=>"unconfirmed"},
            "downstream_body":s.downstream.unwrap_or("unobserved"), "client_receipt":"unknown",
        })
    }

    fn snapshot(&self, phase: &'static str) {
        let event = self.identity.request_event(
            "traffic.response_progress",
            audit::Kind::Traffic,
            &self.request_id,
            "HTTP response body progress",
            serde_json::Value::Object(Default::default()),
        );
        self.events.emit(&self.identity, event, self.details(phase));
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        let emit_terminal = self.always_emit_terminal || {
            let s = self.state();
            let healthy_complete = self.upstream_status < 400
                && s.prepared_status.is_none_or(|status| status < 400)
                && s.protocol == Some(true)
                && s.downstream == Some("complete")
                && !s.reported_quiet;
            !healthy_complete
        };
        if emit_terminal {
            self.snapshot("terminal");
        }
    }
}

// An idle timer is polled only while the upstream body is actually waiting for
// a frame. Backpressure from an unpolled downstream body cannot trigger it.
struct ObservedBody {
    body: Body,
    progress: Arc<Progress>,
    upstream: bool,
    quiet: Option<Pin<Box<tokio::time::Sleep>>>,
    reported_quiet: bool,
}

impl ObservedBody {
    fn wrap(progress: &Arc<Progress>, body: Body, upstream: bool) -> Body {
        Self {
            body,
            progress: progress.clone(),
            upstream,
            quiet: None,
            reported_quiet: false,
        }
        .boxed()
    }
}

impl HttpBody for ObservedBody {
    type Data = Bytes;
    type Error = Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Error>>> {
        let result = Pin::new(&mut self.body).poll_frame(cx);
        match &result {
            Poll::Ready(Some(Ok(frame))) if frame.data_ref().is_some_and(|b| !b.is_empty()) => {
                let bytes = frame.data_ref().expect("data frame").len() as u64;
                let mut s = self.progress.state();
                if self.upstream {
                    let elapsed = self.progress.started.elapsed().as_millis() as u64;
                    s.first_ms.get_or_insert(elapsed);
                    s.last_ms = Some(elapsed);
                    s.upstream_bytes = s.upstream_bytes.saturating_add(bytes);
                } else {
                    s.downstream_bytes = s.downstream_bytes.saturating_add(bytes);
                }
                drop(s);
                if let Some(quiet) = self.quiet.as_mut() {
                    quiet.as_mut().reset(tokio::time::Instant::now() + QUIET);
                }
            }
            Poll::Pending if self.upstream && !self.reported_quiet => {
                let quiet = self
                    .quiet
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(QUIET)));
                if quiet.as_mut().poll(cx).is_ready() {
                    self.reported_quiet = true;
                    self.progress.state().reported_quiet = true;
                    self.progress.snapshot("waiting_for_upstream_data");
                }
            }
            Poll::Ready(Some(Err(_))) if !self.upstream => {
                self.progress.state().downstream = Some("body_error")
            }
            Poll::Ready(None) if !self.upstream => {
                self.progress.state().downstream = Some("complete")
            }
            _ => {}
        }
        result
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

impl Drop for ObservedBody {
    fn drop(&mut self) {
        if !self.upstream {
            let in_progress = self.progress.state().downstream == Some("in_progress");
            if in_progress {
                // The nested body can synchronize completion and update progress.
                // Do not hold the progress lock while querying it.
                let downstream = if self.body.is_end_stream() {
                    "complete"
                } else {
                    "released_before_eof"
                };
                self.progress.state().downstream = Some(downstream);
            }
        }
    }
}
