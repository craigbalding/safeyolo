//! Request-local observation of one agent send. Never owns the message or retries it.
use super::{CoordContext, PreparedMessage, Request, agent, query_parameter, route_parts};
use crate::{ConnectionIdentity, Runtime, audit};
use serde_json::json;
use std::time::Instant;

pub(super) struct Progress<'a> {
    source: Option<(&'a Runtime, &'a ConnectionIdentity)>,
    request: &'a str,
    attempt_id: Option<&'a str>,
    start: Instant,
    message_id: Option<String>,
    stage: &'static str,
    prepared_ms: Option<u64>,
    publishing_ms: Option<u64>,
    submitted_ms: Option<u64>,
    acknowledged_ms: Option<u64>,
    sequence: Option<u64>,
    attention: Option<&'static str>,
}

impl<'a> Progress<'a> {
    pub fn start(request: Request<'a>, context: Option<&CoordContext<'a>>) -> Self {
        let Some(context) = context.filter(|_| {
            request.method == "POST"
                && agent(request.identity).is_some()
                && matches!(route_parts(request), Some((_, "send")))
                && query_parameter(request.path_and_query, "home") == Ok(None)
        }) else {
            return Self::unobserved();
        };
        let mut progress = Self::new(context.source, request.request_id);
        progress.attempt_id = context.attempt_id;
        if let Some(id) = progress.attempt_id {
            progress.emit(
                "coord.send_received",
                "Local room send received",
                json!({"attempt_id": id}),
            );
        }
        progress
    }

    fn new(source: Option<(&'a Runtime, &'a ConnectionIdentity)>, request: &'a str) -> Self {
        Self {
            source,
            request,
            attempt_id: None,
            start: Instant::now(),
            message_id: None,
            stage: "authorize",
            prepared_ms: None,
            publishing_ms: None,
            submitted_ms: None,
            acknowledged_ms: None,
            sequence: None,
            attention: None,
        }
    }

    pub fn unobserved() -> Self {
        Self::new(None, "")
    }

    fn elapsed(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    pub fn reading(&mut self) {
        self.stage = "read_body";
    }

    pub fn authorizing(&mut self) {
        self.stage = "authorize";
    }

    pub fn preparing(&mut self) {
        self.stage = "prepare";
    }

    pub fn prepared(&mut self, message: &PreparedMessage) {
        self.message_id = message.envelope["msg_id"].as_str().map(str::to_owned);
        self.prepared_ms = Some(self.elapsed());
        self.stage = "validate";
    }

    pub fn submitting(&mut self) {
        self.publishing_ms = Some(self.elapsed());
        self.stage = "submit";
    }

    pub fn submitted(&mut self) {
        self.submitted_ms = Some(self.elapsed());
        self.stage = "ack";
    }

    pub fn acknowledged(&mut self, sequence: u64) {
        self.acknowledged_ms = Some(self.elapsed());
        self.sequence = Some(sequence);
        self.stage = "projection";
    }

    pub fn projected(&mut self, attention: &'static str) {
        self.attention = Some(attention);
        self.stage = "complete";
    }

    pub fn finish(mut self) {
        // Before submission, ordinary rejections already have a definitive
        // Agent API response. Only cancellation needs additional evidence.
        if self.publishing_ms.is_none() {
            self.source = None;
        }
        self.record(false);
    }

    fn record(&mut self, cancelled: bool) {
        if self.source.is_none() {
            return;
        }
        let mut details = json!({"stage":self.stage, "cancelled":cancelled, "message_id":self.message_id,
                   "prepared_ms":self.prepared_ms, "publishing_ms":self.publishing_ms,
                   "submitted_ms":self.submitted_ms,"acknowledged_ms":self.acknowledged_ms,
                   "sequence":self.sequence,"attention":self.attention,"elapsed_ms":self.elapsed()});
        if let Some(id) = self.attempt_id {
            details["attempt_id"] = json!(id);
        }
        self.emit(
            "coord.publish_progress",
            "Room publication progress",
            details,
        );
        self.source = None;
    }

    fn emit(&self, name: &'static str, summary: &'static str, details: serde_json::Value) {
        let Some((runtime, identity)) = self.source else {
            return;
        };
        let Some(events) = &runtime.connection_events else {
            return;
        };
        let mut event =
            identity.request_event(name, audit::Kind::Coord, self.request, summary, details);
        events.bind_request(identity, &mut event);
        if runtime.audit.emit(event).is_err() {
            eprintln!("Coord publication progress could not be recorded");
        }
    }
}

impl Drop for Progress<'_> {
    fn drop(&mut self) {
        self.record(true);
    }
}
