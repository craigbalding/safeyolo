//! In-process integration tests owned by safeyolo-proxy-runtime.

#[path = "../../tests/audit_durability.rs"]
mod audit_durability;
#[path = "../../tests/guest_command_output.rs"]
mod guest_command_output;
#[path = "../../tests/guest_probe_recovery.rs"]
mod guest_probe_recovery;
#[path = "../../tests/host_names.rs"]
mod host_names;
#[path = "../../tests/host_semantics.rs"]
mod host_semantics;
