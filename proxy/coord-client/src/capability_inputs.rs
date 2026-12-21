//! Shared capability names and operation payloads. Runtime owners validate authority.
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Definition {
    Controls,
    SupportGrant,
    Delegation,
    SupportOperation,
    DesktopPresent,
    WebPublish,
    EvidenceReads,
    ServiceEffects,
    ServiceDefinition,
    HostExecutionPackage,
    HostExecutionBinding,
}

#[derive(
    schemars::JsonSchema, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Lifecycle {
    StartSandbox,
    StartHarness,
    RestartHarness,
    StopSandbox,
    RestartSandbox,
}

#[derive(schemars::JsonSchema, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
#[schemars(extend("x-scope" = "One granted target and current expected run", "x-lifetime" = "Operation receipts retain uncertain/completed results; authority is rechecked at execution", "x-effects" = "Inspection, guest commands/logs/probes, lifecycle or attributed factory direction, as selected by the action variant.", "x-dependencies" = "Current support grant, owning instance, target identity, runtime/control and peer transport when remote", "x-gaps" = "A valid action alone does not authorize its target or prove runtime readiness."))]
#[schemars(rename = "Action")]
pub enum SupportAction {
    Inspect,
    FactoryState {
        factory: String,
        snapshot_id: String,
    },
    FactoryDirection {
        factory: String,
        snapshot_id: String,
        kind: String,
        text: String,
    },
    GuestCommand {
        command: String,
        timeout_seconds: u64,
    },
    GuestLog {
        path: String,
    },
    GuestProbe {
        timeout_seconds: u64,
    },
    Lifecycle {
        operation: Lifecycle,
    },
}

#[derive(schemars::JsonSchema, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Request")]
pub struct SupportRequest {
    pub operation_id: String,
    pub grant: String,
    pub instance_id: Option<String>,
    pub target_id: String,
    pub expected_run: Option<String>,
    pub operation: SupportAction,
    /// Agent-stated purpose for this use of the grant. Use a short description without secrets.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    #[schemars(length(min = 1, max = 500))]
    pub purpose: String,
}
