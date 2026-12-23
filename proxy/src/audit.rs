//! Process-owned audit adapters. The component owns events and retained JSONL.
#[path = "audit/retained_disclosure.rs"]
pub(crate) mod disclosure;
pub(crate) mod pivot;
#[path = "audit/process_writer.rs"]
mod writer;
pub use safeyolo_audit_log::{
    Approval, ApprovalType, Attribution, AttributionStatus, Decision, Error, ErrorKind, Event,
    ExplainError, ExplainErrorKind, Initiator, Kind, Result, Settings, Severity, Submission,
    parse_record,
};
pub(crate) use safeyolo_audit_log::{
    LocalTail, ResponseProgress, SCHEMA_VERSION, is_request_decision, is_scoped,
};
pub(crate) use safeyolo_audit_log::{
    RequestScope, backup, local_tail, local_tail_matching, selected_tails, wipe,
};
pub use writer::Writer;
