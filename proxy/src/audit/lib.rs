//! Current audit envelopes and one lazy JSONL writer. The caller retains
//! one writer across runtime snapshots; this module performs no global setup.

#[cfg(feature = "events")]
pub mod diagnostic;
#[cfg(feature = "events")]
mod envelope;
#[cfg(feature = "events")]
mod explain;
#[cfg(feature = "events")]
mod nsm;
#[cfg(feature = "events")]
mod reader;
#[cfg(feature = "events")]
pub mod schemas;
#[cfg(feature = "events")]
mod writer;

#[cfg(feature = "events")]
pub use envelope::{
    Approval, ApprovalType, Attribution, AttributionStatus, Decision, Event, Initiator, Kind,
    Severity,
};
#[cfg(feature = "events")]
pub use envelope::{RequestScope, wipe};
#[cfg(feature = "events")]
pub use explain::{ExplainError, ExplainErrorKind};
#[cfg(feature = "events")]
pub use reader::{LocalTail, parse_record};
#[cfg(feature = "events")]
pub use reader::{local_tail, local_tail_matching, selected_tails};
#[cfg(feature = "events")]
pub use writer::backup;
#[cfg(feature = "events")]
pub use writer::{Settings, Submission, Worker, Writer};

use std::fmt;

pub const SCHEMA_VERSION: i64 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorKind {
    Configuration,
    ThreadStart,
    Poisoned,
    Encoding,
    Io,
}

/// Categorical diagnostics never include an event, path or environment value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error(ErrorKind);

impl Error {
    pub fn kind(self) -> ErrorKind {
        self.0
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            ErrorKind::Configuration => "audit settings invalid",
            ErrorKind::ThreadStart => "audit writer could not start",
            ErrorKind::Poisoned => "audit writer state unavailable",
            ErrorKind::Encoding => "audit event encoding failed",
            ErrorKind::Io => "audit file operation failed",
        })
    }
}
impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(feature = "events")]
pub use safeyolo_python_json::wipe_json;
use serde_json::Value;
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub fn json_owned_bytes(value: &Value) -> usize {
    use std::mem::size_of;
    match value {
        Value::String(text) => text.capacity(),
        Value::Array(values) => {
            values.capacity() * size_of::<Value>()
                + values.iter().map(json_owned_bytes).sum::<usize>()
        }
        Value::Object(values) => {
            values.len() * size_of::<(String, Value)>()
                + values
                    .iter()
                    .map(|(key, value)| key.capacity() + json_owned_bytes(value))
                    .sum::<usize>()
        }
        _ => 0,
    }
}

pub fn control_label(name: &str) -> &str {
    match name {
        "network-guard" | "network_guard" => "network",
        "credential-guard" | "credential_guard" => "credentials",
        "pattern-scanner" | "pattern_scanner" => "patterns",
        "test-context" => "test_context",
        "circuit-breaker" | "circuit_breaker" => "circuits",
        "flow-store" => "capture",
        "flow-recorder" => "capture",
        "request-logger" => "audit",
        "sse-streaming" => "streaming",
        "agent-api" | "agent-api-request-guard" => "agent_api",
        "admin-api" => "admin_api",
        "service-gateway" => "services",
        "policy-engine" => "policy",
        other => other,
    }
}
mod file_lock;
#[cfg(feature = "events")]
pub use explain::retained;
pub use file_lock::{HostStateLock, host_state_lock};
#[cfg(feature = "events")]
mod disclosure;
#[cfg(feature = "events")]
pub use disclosure::system_record;
pub fn valid_agent_id(agent_id: &str) -> bool {
    !agent_id.is_empty()
        && agent_id.len() <= 128
        && agent_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}
mod sanitize;
pub use sanitize::{
    sanitize, sanitize_with_limit, strip_terminal_escapes, unicode_range_contains, unicode_safe,
};
mod command;
pub use command::{display_command, shell_quote};

#[cfg(feature = "events")]
pub use nsm::{ResponseProgress, SocketProgress, is_request_decision, is_scoped};
