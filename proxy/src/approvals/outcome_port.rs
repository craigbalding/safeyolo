//! Concrete domain port inverting approval outcome dispatch and live-state
//! checks out of `approvals::pending`.
//!
//! Approval persistence, authority digests, option validation, and decision
//! transactions remain inside `approvals::pending`. Domain-specific revision
//! lookups, live-state inspection, and outcome execution route through
//! [`ApprovalOutcomePort`].

use std::{path::Path, sync::Arc};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    ApprovalError, ErrorKind, Result, invalid,
    network_action::Decision,
    pending::{Record, unavailable},
};
use crate::{
    Runtime, RuntimeState,
    audit::Writer,
    policy::{Policy, delegation::IssuedAccess},
};

/// Minimal participant view required by approval explanations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomParticipantView {
    pub principal_kind: String,
    pub principal_id: String,
    pub permissions: Vec<String>,
}

/// Serialized delegated reviewer identity passed across the approval outcome port.
#[derive(Clone, Debug)]
pub struct DelegationReviewer {
    pub caller: Value,
    pub delegation: String,
}

/// Classification of an `operator_action` approval's `action_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperatorActionKind {
    WebPublish,
    ServiceTriage,
    HostHealth,
    HostInspect,
    DesktopPresent,
}

impl OperatorActionKind {
    pub fn is_diagnostic(self) -> bool {
        matches!(
            self,
            Self::ServiceTriage | Self::HostHealth | Self::HostInspect
        )
    }
}

/// Narrow domain port for approval revision checks, live-state queries, and
/// outcome execution owned by higher-layer subsystems.
pub trait ApprovalOutcomePort: Send + Sync {
    fn host_operation_revision(&self, policy: &Policy, action: &Value) -> Option<String>;
    fn signal_response_revision(&self, policy: &Policy, action: &Value) -> Option<String>;
    fn coord_collaboration_revision(&self, policy: &Policy, action: &Value) -> Option<String>;
    fn coord_access_room_basis(&self, policy: &Policy, room_id: &str) -> Option<Value>;

    fn classify_operator_action(&self, action_id: &Value) -> OperatorActionKind;
    fn diagnostic_lifetime_authority(&self, action: &Value) -> Value;
    fn operator_action_remaining_calls(&self, action: &Value, diagnostic_calls: u32)
    -> Option<u32>;
    fn operator_action_agent_result(&self, result: &Value) -> Value;
    fn operator_action_preview(
        &self,
        state: &RuntimeState,
        record: &Record,
        operator_detail: bool,
    ) -> Option<Value>;
    fn coord_room_participants(
        &self,
        policy: &Policy,
        room_id: &str,
    ) -> Option<Vec<RoomParticipantView>>;

    fn peer_support_instance_id(&self, identity_root: &Path) -> Option<String>;
    fn operator_action_configuration_current(&self, state: &RuntimeState, action: &Value) -> bool;
    fn host_operation_principal_current(
        &self,
        runtime: &Runtime,
        policy: &Policy,
        action: &Value,
    ) -> bool;
    fn coord_access_issued_effective(&self, policy: &Policy, grant: &IssuedAccess) -> bool;
    fn desktop_presentation_source_state(
        &self,
        state: &RuntimeState,
        action: &Value,
        approval_id: &str,
    ) -> Option<(bool, Option<String>)>;
    fn coord_collaboration_active_participants(
        &self,
        policy: &Policy,
        room_id: &str,
    ) -> Result<Vec<String>>;

    fn resolve_signal_response(
        &self,
        state: &RuntimeState,
        writer: &Writer,
        id: &str,
        decision: Decision,
        delegated: bool,
    ) -> Result<(u16, Value)>;
    fn resolve_operator_action(
        &self,
        state: &RuntimeState,
        writer: &Writer,
        id: &str,
        decision: Decision,
        option: Option<&str>,
        reviewer: Option<&DelegationReviewer>,
    ) -> Result<(u16, Value)>;
    fn verify_host_operation_principal(
        &self,
        state: &RuntimeState,
        policy: &Policy,
        action: &Value,
    ) -> Result<()>;
    fn prepare_coord_collaboration(&self, policy: &Policy, record: &Record) -> Result<()>;
    fn prepare_coord_membership(
        &self,
        policy: &Policy,
        saved: &Policy,
        record: &Record,
        issued: &IssuedAccess,
    ) -> Result<IssuedAccess>;
    fn revoke_collaboration_identity(
        &self,
        data_dir: &Path,
        agent_id: &str,
    ) -> std::result::Result<(), crate::Error>;
    fn mark_operator_action_interrupted(&self, result: &mut Value);
    fn project_retains_review(&self, policy: &Policy, record: &Record) -> bool;
    fn operator_action_configuration_revision_current(
        &self,
        policy: &Policy,
        action: &Value,
    ) -> Result<bool>;
}

/// Base runtime approval-outcome implementation handling core Coord, Peer
/// Support, and Host Execution revision hooks, with fail-closed defaults for
/// Signals, Operator Actions, and Desktop Presentation hooks layered by
/// higher crates (`safeyolo-jobs-signals`, `safeyolo-host-lifecycle`).
pub struct RuntimeApprovalOutcomes;

impl ApprovalOutcomePort for RuntimeApprovalOutcomes {
    fn host_operation_revision(&self, policy: &Policy, action: &Value) -> Option<String> {
        crate::host_execution::gateway::approval_revision(policy, action)
    }

    fn signal_response_revision(&self, _policy: &Policy, _action: &Value) -> Option<String> {
        None
    }

    fn coord_collaboration_revision(&self, policy: &Policy, action: &Value) -> Option<String> {
        crate::coord_rooms::collaboration::revision(policy, action)
    }

    fn coord_access_room_basis(&self, policy: &Policy, room_id: &str) -> Option<Value> {
        crate::coord_rooms::membership::room_basis(policy, room_id).ok()
    }

    fn classify_operator_action(&self, action_id: &Value) -> OperatorActionKind {
        match action_id.as_str() {
            Some(crate::operator_actions::WEB_PRESENT) => OperatorActionKind::WebPublish,
            Some(crate::operator_actions::service_triage::ACTION) => {
                OperatorActionKind::ServiceTriage
            }
            Some(crate::operator_actions::host_health::ACTION) => OperatorActionKind::HostHealth,
            Some(crate::operator_actions::host_inspect::ACTION) => OperatorActionKind::HostInspect,
            _ => OperatorActionKind::DesktopPresent,
        }
    }

    fn diagnostic_lifetime_authority(&self, action: &Value) -> Value {
        use crate::operator_actions::diagnostic_lifetime::Lifetime;

        match Lifetime::parse(&action["diagnostic_lifetime"]) {
            Ok(Lifetime::Standing { .. }) => {
                json!("Verified runs of the approved agent share one total call budget.")
            }
            Ok(Lifetime::OneOff { .. }) => json!(
                "The original run can investigate until the call budget or time limit is reached."
            ),
            Ok(Lifetime::Timed { calls: Some(calls) }) => json!(format!(
                "The original run can recheck the approved scope until expiry or {calls} calls total."
            )),
            Ok(Lifetime::Timed { calls: None }) => {
                json!("The original run can recheck the approved scope until the grant expires.")
            }
            Err(_) => json!("The diagnostic lifetime is unavailable."),
        }
    }

    fn operator_action_remaining_calls(
        &self,
        action: &Value,
        diagnostic_calls: u32,
    ) -> Option<u32> {
        crate::operator_actions::diagnostic_lifetime::Lifetime::parse(
            &action["diagnostic_lifetime"],
        )
        .ok()
        .and_then(|lifetime| lifetime.calls())
        .map(|budget| budget.saturating_sub(diagnostic_calls))
    }

    fn operator_action_agent_result(&self, result: &Value) -> Value {
        crate::operator_actions::agent_result(result)
    }

    fn operator_action_preview(
        &self,
        _state: &RuntimeState,
        _record: &Record,
        _operator_detail: bool,
    ) -> Option<Value> {
        None
    }

    fn coord_room_participants(
        &self,
        policy: &Policy,
        room_id: &str,
    ) -> Option<Vec<RoomParticipantView>> {
        crate::coord_rooms::membership::participants(policy, room_id)
            .ok()
            .map(|members| {
                members
                    .into_iter()
                    .map(|member| RoomParticipantView {
                        principal_kind: member.principal_kind,
                        principal_id: member.principal_id,
                        permissions: member.permissions,
                    })
                    .collect()
            })
    }

    fn peer_support_instance_id(&self, identity_root: &Path) -> Option<String> {
        crate::peer_support::events::instance(identity_root).ok()
    }

    fn operator_action_configuration_current(
        &self,
        _state: &RuntimeState,
        _action: &Value,
    ) -> bool {
        false
    }

    fn host_operation_principal_current(
        &self,
        runtime: &Runtime,
        policy: &Policy,
        action: &Value,
    ) -> bool {
        let Ok(binding) = crate::host_execution::gateway::binding(
            policy,
            action["host_binding"].as_str().unwrap_or(""),
        ) else {
            return false;
        };
        let Ok(run) = serde_json::from_value::<crate::host_runs::AgentRun>(action["run"].clone())
        else {
            return false;
        };
        binding.principal(runtime, &run).is_ok()
    }

    fn coord_access_issued_effective(&self, policy: &Policy, grant: &IssuedAccess) -> bool {
        crate::coord_rooms::membership::issued_effective(policy, grant).unwrap_or(false)
    }

    fn desktop_presentation_source_state(
        &self,
        _state: &RuntimeState,
        _action: &Value,
        _approval_id: &str,
    ) -> Option<(bool, Option<String>)> {
        None
    }

    fn coord_collaboration_active_participants(
        &self,
        policy: &Policy,
        room_id: &str,
    ) -> Result<Vec<String>> {
        let members = (|| -> std::result::Result<_, crate::Error> {
            let root = crate::coord_rooms::membership::root(policy)?;
            let conn = crate::coord_rooms::open(&root)?;
            crate::coord_rooms::collaboration::members(&conn, room_id)
        })()
        .map_err(unavailable)?;
        Ok(members
            .into_iter()
            .map(|member| member.participant.principal_id)
            .collect())
    }

    fn resolve_signal_response(
        &self,
        _state: &RuntimeState,
        _writer: &Writer,
        _id: &str,
        _decision: Decision,
        _delegated: bool,
    ) -> Result<(u16, Value)> {
        Err(invalid(
            "signal response resolution requires jobs-signals runtime",
        ))
    }

    fn resolve_operator_action(
        &self,
        _state: &RuntimeState,
        _writer: &Writer,
        _id: &str,
        _decision: Decision,
        _option: Option<&str>,
        reviewer: Option<&DelegationReviewer>,
    ) -> Result<(u16, Value)> {
        if let Some(reviewer) = reviewer {
            let _: crate::peer_support::Caller = serde_json::from_value(reviewer.caller.clone())
                .map_err(|_| invalid("reviewer identity unavailable"))?;
        }
        Err(invalid("operator action execution requires host lifecycle"))
    }

    fn verify_host_operation_principal(
        &self,
        state: &RuntimeState,
        policy: &Policy,
        action: &Value,
    ) -> Result<()> {
        let binding = crate::host_execution::gateway::binding(
            policy,
            action["host_binding"]
                .as_str()
                .ok_or_else(|| invalid("host binding unavailable"))?,
        )
        .map_err(unavailable)?;
        let run: crate::host_runs::AgentRun =
            serde_json::from_value(action["run"].clone()).map_err(unavailable)?;
        let runtime = state
            .read()
            .map_err(|_| invalid("host runtime unavailable"))?
            .clone();
        binding.principal(&runtime, &run).map_err(unavailable)?;
        Ok(())
    }

    fn prepare_coord_collaboration(&self, policy: &Policy, record: &Record) -> Result<()> {
        crate::coord_rooms::collaboration::prepare(policy, record).map_err(|_| ApprovalError {
            kind: ErrorKind::Io,
            message: "collaboration room preparation unavailable; inspect Coord status and the canonical approval before retrying".into(),
        })
    }

    fn prepare_coord_membership(
        &self,
        policy: &Policy,
        saved: &Policy,
        record: &Record,
        issued: &IssuedAccess,
    ) -> Result<IssuedAccess> {
        crate::coord_rooms::membership::prepare(policy, saved, record, issued).map_err(unavailable)
    }

    fn revoke_collaboration_identity(
        &self,
        data_dir: &Path,
        agent_id: &str,
    ) -> std::result::Result<(), crate::Error> {
        crate::coord_rooms::collaboration::revoke_identity(data_dir, agent_id)
    }

    fn mark_operator_action_interrupted(&self, result: &mut Value) {
        crate::operator_actions::mark_execution_interrupted(result);
    }

    fn project_retains_review(&self, policy: &Policy, record: &Record) -> bool {
        crate::project::retains_review(policy, record)
    }

    fn operator_action_configuration_revision_current(
        &self,
        policy: &Policy,
        action: &Value,
    ) -> Result<bool> {
        let path = policy
            .identity_root()
            .ok_or_else(|| invalid("desktop host configuration unavailable"))?
            .join("config.toml");
        Ok(crate::host_platform::with_config(path, || {
            (if action["action_id"] == crate::operator_actions::WEB_PRESENT {
                crate::desktop_present::web::configuration_revision()
            } else {
                crate::desktop_present::configuration_revision()
            })
            .is_ok_and(|revision| action["configuration_revision"] == revision)
        }))
    }
}

/// Flat [`ApprovalOutcomePort`] composite routing each domain hook to its
/// explicit owner slot, falling back to `base` (defaulting to
/// [`RuntimeApprovalOutcomes`]) when a slot is unset.
pub struct CompositeApprovalOutcomes {
    base: Arc<dyn ApprovalOutcomePort>,
    signals: Option<Arc<dyn ApprovalOutcomePort>>,
    operator_actions: Option<Arc<dyn ApprovalOutcomePort>>,
}

impl Default for CompositeApprovalOutcomes {
    fn default() -> Self {
        Self::new()
    }
}

impl CompositeApprovalOutcomes {
    pub fn new() -> Self {
        Self {
            base: Arc::new(RuntimeApprovalOutcomes),
            signals: None,
            operator_actions: None,
        }
    }

    pub fn with_signals(mut self, signals: Arc<dyn ApprovalOutcomePort>) -> Self {
        self.signals = Some(signals);
        self
    }

    pub fn with_operator_actions(mut self, operator_actions: Arc<dyn ApprovalOutcomePort>) -> Self {
        self.operator_actions = Some(operator_actions);
        self
    }

    fn signals_port(&self) -> &dyn ApprovalOutcomePort {
        self.signals.as_deref().unwrap_or(&*self.base)
    }

    fn operator_actions_port(&self) -> &dyn ApprovalOutcomePort {
        self.operator_actions.as_deref().unwrap_or(&*self.base)
    }
}

impl ApprovalOutcomePort for CompositeApprovalOutcomes {
    fn host_operation_revision(&self, policy: &Policy, action: &Value) -> Option<String> {
        self.base.host_operation_revision(policy, action)
    }

    fn signal_response_revision(&self, policy: &Policy, action: &Value) -> Option<String> {
        self.signals_port().signal_response_revision(policy, action)
    }

    fn coord_collaboration_revision(&self, policy: &Policy, action: &Value) -> Option<String> {
        self.base.coord_collaboration_revision(policy, action)
    }

    fn coord_access_room_basis(&self, policy: &Policy, room_id: &str) -> Option<Value> {
        self.base.coord_access_room_basis(policy, room_id)
    }

    fn classify_operator_action(&self, action_id: &Value) -> OperatorActionKind {
        self.base.classify_operator_action(action_id)
    }

    fn diagnostic_lifetime_authority(&self, action: &Value) -> Value {
        self.base.diagnostic_lifetime_authority(action)
    }

    fn operator_action_remaining_calls(
        &self,
        action: &Value,
        diagnostic_calls: u32,
    ) -> Option<u32> {
        self.base
            .operator_action_remaining_calls(action, diagnostic_calls)
    }

    fn operator_action_agent_result(&self, result: &Value) -> Value {
        self.base.operator_action_agent_result(result)
    }

    fn operator_action_preview(
        &self,
        state: &RuntimeState,
        record: &Record,
        operator_detail: bool,
    ) -> Option<Value> {
        self.operator_actions_port()
            .operator_action_preview(state, record, operator_detail)
    }

    fn coord_room_participants(
        &self,
        policy: &Policy,
        room_id: &str,
    ) -> Option<Vec<RoomParticipantView>> {
        self.base.coord_room_participants(policy, room_id)
    }

    fn peer_support_instance_id(&self, identity_root: &Path) -> Option<String> {
        self.base.peer_support_instance_id(identity_root)
    }

    fn operator_action_configuration_current(&self, state: &RuntimeState, action: &Value) -> bool {
        self.operator_actions_port()
            .operator_action_configuration_current(state, action)
    }

    fn host_operation_principal_current(
        &self,
        runtime: &Runtime,
        policy: &Policy,
        action: &Value,
    ) -> bool {
        self.base
            .host_operation_principal_current(runtime, policy, action)
    }

    fn coord_access_issued_effective(&self, policy: &Policy, grant: &IssuedAccess) -> bool {
        self.base.coord_access_issued_effective(policy, grant)
    }

    fn desktop_presentation_source_state(
        &self,
        state: &RuntimeState,
        action: &Value,
        approval_id: &str,
    ) -> Option<(bool, Option<String>)> {
        self.operator_actions_port()
            .desktop_presentation_source_state(state, action, approval_id)
    }

    fn coord_collaboration_active_participants(
        &self,
        policy: &Policy,
        room_id: &str,
    ) -> Result<Vec<String>> {
        self.base
            .coord_collaboration_active_participants(policy, room_id)
    }

    fn resolve_signal_response(
        &self,
        state: &RuntimeState,
        writer: &Writer,
        id: &str,
        decision: Decision,
        delegated: bool,
    ) -> Result<(u16, Value)> {
        self.signals_port()
            .resolve_signal_response(state, writer, id, decision, delegated)
    }

    fn resolve_operator_action(
        &self,
        state: &RuntimeState,
        writer: &Writer,
        id: &str,
        decision: Decision,
        option: Option<&str>,
        reviewer: Option<&DelegationReviewer>,
    ) -> Result<(u16, Value)> {
        self.operator_actions_port()
            .resolve_operator_action(state, writer, id, decision, option, reviewer)
    }

    fn verify_host_operation_principal(
        &self,
        state: &RuntimeState,
        policy: &Policy,
        action: &Value,
    ) -> Result<()> {
        self.base
            .verify_host_operation_principal(state, policy, action)
    }

    fn prepare_coord_collaboration(&self, policy: &Policy, record: &Record) -> Result<()> {
        self.base.prepare_coord_collaboration(policy, record)
    }

    fn prepare_coord_membership(
        &self,
        policy: &Policy,
        saved: &Policy,
        record: &Record,
        issued: &IssuedAccess,
    ) -> Result<IssuedAccess> {
        self.base
            .prepare_coord_membership(policy, saved, record, issued)
    }

    fn revoke_collaboration_identity(
        &self,
        data_dir: &Path,
        agent_id: &str,
    ) -> std::result::Result<(), crate::Error> {
        self.base.revoke_collaboration_identity(data_dir, agent_id)
    }

    fn mark_operator_action_interrupted(&self, result: &mut Value) {
        self.base.mark_operator_action_interrupted(result);
    }

    fn project_retains_review(&self, policy: &Policy, record: &Record) -> bool {
        self.base.project_retains_review(policy, record)
    }

    fn operator_action_configuration_revision_current(
        &self,
        policy: &Policy,
        action: &Value,
    ) -> Result<bool> {
        self.base
            .operator_action_configuration_revision_current(policy, action)
    }
}

/// Construct the default production [`ApprovalOutcomePort`] implementation.
pub fn default_outcomes() -> Arc<dyn ApprovalOutcomePort> {
    Arc::new(RuntimeApprovalOutcomes)
}

/// Resolve the active [`ApprovalOutcomePort`] from `RuntimeState`, falling back
/// to the default implementation when called without a live runtime.
pub fn for_state(state: Option<&RuntimeState>) -> Arc<dyn ApprovalOutcomePort> {
    state
        .map(|state| {
            state
                .read()
                .unwrap_or_else(|error| error.into_inner())
                .approval_outcomes()
                .clone()
        })
        .unwrap_or_else(default_outcomes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingOutcomes {
        signal_revisions: AtomicUsize,
        signal_resolves: AtomicUsize,
        revoked_identities: std::sync::Mutex<Vec<String>>,
    }

    impl CountingOutcomes {
        fn new() -> Self {
            Self {
                signal_revisions: AtomicUsize::new(0),
                signal_resolves: AtomicUsize::new(0),
                revoked_identities: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    impl ApprovalOutcomePort for CountingOutcomes {
        fn host_operation_revision(&self, _policy: &Policy, _action: &Value) -> Option<String> {
            Some("host-rev-stub".into())
        }
        fn signal_response_revision(&self, _policy: &Policy, _action: &Value) -> Option<String> {
            self.signal_revisions.fetch_add(1, Ordering::SeqCst);
            Some("signal-rev-stub".into())
        }
        fn coord_collaboration_revision(
            &self,
            _policy: &Policy,
            _action: &Value,
        ) -> Option<String> {
            Some("collab-rev-stub".into())
        }
        fn coord_access_room_basis(&self, _policy: &Policy, _room_id: &str) -> Option<Value> {
            Some(json!({"room":"stub"}))
        }
        fn classify_operator_action(&self, _action_id: &Value) -> OperatorActionKind {
            OperatorActionKind::DesktopPresent
        }
        fn diagnostic_lifetime_authority(&self, _action: &Value) -> Value {
            json!("stub")
        }
        fn operator_action_remaining_calls(
            &self,
            _action: &Value,
            _diagnostic_calls: u32,
        ) -> Option<u32> {
            None
        }
        fn operator_action_agent_result(&self, result: &Value) -> Value {
            result.clone()
        }
        fn operator_action_preview(
            &self,
            _state: &RuntimeState,
            _record: &Record,
            _operator_detail: bool,
        ) -> Option<Value> {
            None
        }
        fn coord_room_participants(
            &self,
            _policy: &Policy,
            _room_id: &str,
        ) -> Option<Vec<RoomParticipantView>> {
            None
        }
        fn peer_support_instance_id(&self, _identity_root: &Path) -> Option<String> {
            None
        }
        fn operator_action_configuration_current(
            &self,
            _state: &RuntimeState,
            _action: &Value,
        ) -> bool {
            true
        }
        fn host_operation_principal_current(
            &self,
            _runtime: &Runtime,
            _policy: &Policy,
            _action: &Value,
        ) -> bool {
            true
        }
        fn coord_access_issued_effective(&self, _policy: &Policy, _grant: &IssuedAccess) -> bool {
            true
        }
        fn desktop_presentation_source_state(
            &self,
            _state: &RuntimeState,
            _action: &Value,
            _approval_id: &str,
        ) -> Option<(bool, Option<String>)> {
            None
        }
        fn coord_collaboration_active_participants(
            &self,
            _policy: &Policy,
            _room_id: &str,
        ) -> Result<Vec<String>> {
            Ok(Vec::new())
        }
        fn resolve_signal_response(
            &self,
            _state: &RuntimeState,
            _writer: &Writer,
            id: &str,
            _decision: Decision,
            _delegated: bool,
        ) -> Result<(u16, Value)> {
            self.signal_resolves.fetch_add(1, Ordering::SeqCst);
            Ok((200, json!({"approval_id": id, "stubbed": true})))
        }
        fn resolve_operator_action(
            &self,
            _state: &RuntimeState,
            _writer: &Writer,
            _id: &str,
            _decision: Decision,
            _option: Option<&str>,
            _reviewer: Option<&DelegationReviewer>,
        ) -> Result<(u16, Value)> {
            Err(invalid("unused in stub"))
        }
        fn verify_host_operation_principal(
            &self,
            _state: &RuntimeState,
            _policy: &Policy,
            _action: &Value,
        ) -> Result<()> {
            Ok(())
        }
        fn prepare_coord_collaboration(&self, _policy: &Policy, _record: &Record) -> Result<()> {
            Ok(())
        }
        fn prepare_coord_membership(
            &self,
            _policy: &Policy,
            _saved: &Policy,
            _record: &Record,
            issued: &IssuedAccess,
        ) -> Result<IssuedAccess> {
            Ok(issued.clone())
        }
        fn revoke_collaboration_identity(
            &self,
            _data_dir: &Path,
            agent_id: &str,
        ) -> std::result::Result<(), crate::Error> {
            self.revoked_identities
                .lock()
                .unwrap()
                .push(agent_id.to_owned());
            Ok(())
        }
        fn mark_operator_action_interrupted(&self, _result: &mut Value) {}
        fn project_retains_review(&self, _policy: &Policy, _record: &Record) -> bool {
            false
        }
        fn operator_action_configuration_revision_current(
            &self,
            _policy: &Policy,
            _action: &Value,
        ) -> Result<bool> {
            Ok(true)
        }
    }

    #[test]
    fn revision_with_routes_through_injected_outcome_port() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.toml");
        std::fs::write(&path, "[agents]\n").unwrap();
        let policy = Policy::from_native_path(&path).unwrap();
        let port = CountingOutcomes::new();
        let rev = crate::approvals::pending::revision_with(
            &port,
            &policy,
            &json!({"kind": "signal_response"}),
        );
        assert_eq!(rev.as_deref(), Some("signal-rev-stub"));
        assert_eq!(port.signal_revisions.load(Ordering::SeqCst), 1);
        assert_eq!(
            crate::approvals::pending::revision_with(
                &port,
                &policy,
                &json!({"kind": "host_operation"}),
            )
            .as_deref(),
            Some("host-rev-stub")
        );
        assert_eq!(
            crate::approvals::pending::revision_with(
                &port,
                &policy,
                &json!({"kind": "coord_collaboration"}),
            )
            .as_deref(),
            Some("collab-rev-stub")
        );
        assert!(
            crate::approvals::pending::revision_with(
                &port,
                &policy,
                &json!({"kind": "coord_access", "room_id": "room-1"}),
            )
            .is_some()
        );
    }

    #[tokio::test]
    async fn resolve_as_and_reload_route_through_injected_runtime_outcome_port() {
        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("policy.toml");
        let agent_id = "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        std::fs::write(
            &policy_path,
            format!("[agents.alice]\nagent_id = \"{agent_id}\"\n"),
        )
        .unwrap();
        let mut config: crate::Config = serde_json::from_value(json!({
            "native_product": true,
            "policy_file": policy_path,
            "data_dir": dir.path().join("data"),
            "listeners": [],
            "admin_port": 0,
            "readiness_file": dir.path().join("ready"),
            "audit_log_path": dir.path().join("audit.jsonl"),
            "flow_store_enabled": false,
            "circuit_breaker_enabled": false,
        }))
        .unwrap();
        config.native_config_dir = Some(dir.path().to_owned());
        let port = Arc::new(CountingOutcomes::new());
        let mut proxy = crate::Proxy::start_with_ports(
            config.clone(),
            crate::test_handlers::admin_router,
            crate::test_handlers::http_handler(),
            crate::coord_support::noop_coord(),
            Box::new(crate::proxy_lifecycle::NoopProxyLifecycle),
            port.clone(),
            crate::jobs::default_jobs(),
        )
        .await
        .unwrap();

        // Reload removing alice (while keeping bob) must preserve the injected
        // port and invoke revocation through it.
        let bob_id = "ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        std::fs::write(
            &policy_path,
            format!("[agents.bob]\nagent_id = \"{bob_id}\"\n"),
        )
        .unwrap();
        proxy.reload(config).await.unwrap();
        assert_eq!(
            *port.revoked_identities.lock().unwrap(),
            vec![agent_id.to_owned()]
        );

        let state = proxy.runtime_for_test();
        let runtime = state.read().unwrap().clone();
        let writer = runtime.audit().clone();
        let policy = runtime.policy.as_deref().unwrap();
        let authority = crate::approvals::pending::Authority {
            action: json!({"kind": "signal_response", "agent": "bob", "agent_id": bob_id}),
            revision: "signal-rev-stub".into(),
            method: "POST".into(),
            scheme: "https".into(),
            port: None,
            resource_digest: "digest-stub".into(),
            options: vec![crate::approvals::pending::OptionScope {
                id: "once".into(),
                effect: "Once".into(),
                session_id: None,
                parameters: json!({}),
            }],
            expires_at: None,
            credential_bindings: std::collections::BTreeMap::new(),
        };
        let record = writer
            .approvals()
            .submit_with(authority.clone(), "req-stub", policy, port.as_ref())
            .unwrap();
        let deduped = writer
            .approvals()
            .submit_with(authority, "req-stub-2", policy, port.as_ref())
            .unwrap();
        assert_eq!(deduped.approval_id, record.approval_id);

        // claim_attention (default_outcomes) sees "superseded" -> false,
        // while claim_attention_with (injected port) sees "pending" -> true.
        assert!(
            !writer
                .approvals()
                .claim_attention(&record.approval_id, "operator", policy)
                .unwrap()
        );
        assert!(
            writer
                .approvals()
                .claim_attention_with(&record.approval_id, "operator", policy, port.as_ref())
                .unwrap()
        );

        // current_view and inspect with Some(&state) use the injected port
        // (matching "signal-rev-stub" -> "pending"), whereas None falls back to
        // default_outcomes() (no live signal -> "superseded").
        let live_view =
            crate::approvals::pending::current_view(&writer, policy, &record, Some(&state))
                .unwrap();
        assert_eq!(live_view["status"], json!("pending"));
        let fallback_view =
            crate::approvals::pending::current_view(&writer, policy, &record, None).unwrap();
        assert_eq!(fallback_view["status"], json!("superseded"));
        let inspected =
            crate::approvals::pending::inspect(&writer, policy, &record, Some(&state)).unwrap();
        assert_eq!(inspected["status"], json!("pending"));

        // Store::result_page and Store::result route refresh_result and
        // review_references status checks through the supplied port.
        let before_revs = port.signal_revisions.load(Ordering::SeqCst);
        let (_next, _ready) = writer
            .approvals()
            .result_page(policy, 0, port.as_ref())
            .unwrap();
        assert!(port.signal_revisions.load(Ordering::SeqCst) > before_revs);
        let before_result_revs = port.signal_revisions.load(Ordering::SeqCst);
        let review_ref = crate::approvals::pending::results::Reference {
            approval_id: record.approval_id.clone(),
            source: "review".into(),
            agent_id: "agent-1".into(),
            attention_id: "att-1".into(),
        };
        let _ = writer
            .approvals()
            .result(&review_ref, policy, port.as_ref())
            .unwrap();
        assert!(port.signal_revisions.load(Ordering::SeqCst) > before_result_revs);

        let result = crate::approvals::pending::resolve_as(
            &state,
            &writer,
            &record.approval_id,
            Decision::Approve,
            Some("once"),
            None,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(result.0, 200);
        assert_eq!(result.1["stubbed"], json!(true));
        assert_eq!(port.signal_resolves.load(Ordering::SeqCst), 1);

        // Malformed DelegationReviewer returns ErrorKind::Invalid (not Io).
        let malformed = DelegationReviewer {
            caller: json!({"unexpected": true}),
            delegation: "support".into(),
        };
        let err = RuntimeApprovalOutcomes
            .resolve_operator_action(
                &state,
                &writer,
                &record.approval_id,
                Decision::Approve,
                Some("once"),
                Some(&malformed),
            )
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Invalid);

        proxy.shutdown().await;
    }

    #[test]
    fn delegation_reviewer_caller_round_trip_preserves_local_and_remote_identities() {
        let local = crate::peer_support::Caller::local(&crate::host_runs::AgentRun {
            agent: "alice".into(),
            agent_id: "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            run_id: "11111111111111111111111111111111".into(),
        });
        let local_value = serde_json::to_value(&local).unwrap();
        let local_back: crate::peer_support::Caller = serde_json::from_value(local_value).unwrap();
        assert_eq!(local_back.run, local.run);
        assert!(local_back.remote.is_none());

        let remote = crate::peer_support::Caller {
            run: local.run.clone(),
            remote: Some(crate::coord_rooms::federation::RemoteAgent {
                instance_id: "inst-remote".into(),
                agent_id: "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                principal_id: "principal-remote".into(),
                display_name: "Alice Remote".into(),
                epoch: 42,
            }),
        };
        let remote_value = serde_json::to_value(&remote).unwrap();
        let remote_back: crate::peer_support::Caller =
            serde_json::from_value(remote_value).unwrap();
        assert_eq!(remote_back.run, remote.run);
        let back_remote = remote_back.remote.expect("remote identity preserved");
        assert_eq!(back_remote.instance_id, "inst-remote");
        assert_eq!(back_remote.agent_id, "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(back_remote.principal_id, "principal-remote");
        assert_eq!(back_remote.display_name, "Alice Remote");
        assert_eq!(back_remote.epoch, 42);
    }

    #[tokio::test]
    async fn composite_approval_outcomes_routes_explicit_slots_and_fails_closed() {
        struct OperatorActionStub {
            previews: AtomicUsize,
            configs: AtomicUsize,
            sources: AtomicUsize,
            resolves: AtomicUsize,
        }

        impl ApprovalOutcomePort for OperatorActionStub {
            fn host_operation_revision(&self, _policy: &Policy, _action: &Value) -> Option<String> {
                panic!("host_operation_revision must not route to operator_actions slot")
            }
            fn signal_response_revision(
                &self,
                _policy: &Policy,
                _action: &Value,
            ) -> Option<String> {
                panic!("signal_response_revision must not route to operator_actions slot")
            }
            fn coord_collaboration_revision(
                &self,
                _policy: &Policy,
                _action: &Value,
            ) -> Option<String> {
                panic!("coord_collaboration_revision must not route to operator_actions slot")
            }
            fn coord_access_room_basis(&self, _policy: &Policy, _room_id: &str) -> Option<Value> {
                panic!("coord_access_room_basis must not route to operator_actions slot")
            }
            fn classify_operator_action(&self, _action_id: &Value) -> OperatorActionKind {
                panic!("classify_operator_action must not route to operator_actions slot")
            }
            fn diagnostic_lifetime_authority(&self, _action: &Value) -> Value {
                panic!("diagnostic_lifetime_authority must not route to operator_actions slot")
            }
            fn operator_action_remaining_calls(
                &self,
                _action: &Value,
                _diagnostic_calls: u32,
            ) -> Option<u32> {
                panic!("operator_action_remaining_calls must not route to operator_actions slot")
            }
            fn operator_action_agent_result(&self, _result: &Value) -> Value {
                panic!("operator_action_agent_result must not route to operator_actions slot")
            }
            fn operator_action_preview(
                &self,
                _state: &RuntimeState,
                _record: &Record,
                _operator_detail: bool,
            ) -> Option<Value> {
                self.previews.fetch_add(1, Ordering::SeqCst);
                Some(json!({"preview": "stub"}))
            }
            fn coord_room_participants(
                &self,
                _policy: &Policy,
                _room_id: &str,
            ) -> Option<Vec<RoomParticipantView>> {
                panic!("coord_room_participants must not route to operator_actions slot")
            }
            fn peer_support_instance_id(&self, _identity_root: &Path) -> Option<String> {
                panic!("peer_support_instance_id must not route to operator_actions slot")
            }
            fn operator_action_configuration_current(
                &self,
                _state: &RuntimeState,
                _action: &Value,
            ) -> bool {
                self.configs.fetch_add(1, Ordering::SeqCst);
                true
            }
            fn host_operation_principal_current(
                &self,
                _runtime: &Runtime,
                _policy: &Policy,
                _action: &Value,
            ) -> bool {
                panic!("host_operation_principal_current must not route to operator_actions slot")
            }
            fn coord_access_issued_effective(
                &self,
                _policy: &Policy,
                _grant: &IssuedAccess,
            ) -> bool {
                panic!("coord_access_issued_effective must not route to operator_actions slot")
            }
            fn desktop_presentation_source_state(
                &self,
                _state: &RuntimeState,
                _action: &Value,
                _approval_id: &str,
            ) -> Option<(bool, Option<String>)> {
                self.sources.fetch_add(1, Ordering::SeqCst);
                Some((true, Some("live".into())))
            }
            fn coord_collaboration_active_participants(
                &self,
                _policy: &Policy,
                _room_id: &str,
            ) -> Result<Vec<String>> {
                panic!(
                    "coord_collaboration_active_participants must not route to operator_actions slot"
                )
            }
            fn resolve_signal_response(
                &self,
                _state: &RuntimeState,
                _writer: &Writer,
                _id: &str,
                _decision: Decision,
                _delegated: bool,
            ) -> Result<(u16, Value)> {
                panic!("resolve_signal_response must not route to operator_actions slot")
            }
            fn resolve_operator_action(
                &self,
                _state: &RuntimeState,
                _writer: &Writer,
                id: &str,
                _decision: Decision,
                _option: Option<&str>,
                _reviewer: Option<&DelegationReviewer>,
            ) -> Result<(u16, Value)> {
                self.resolves.fetch_add(1, Ordering::SeqCst);
                Ok((200, json!({"approval_id": id, "operator_stub": true})))
            }
            fn verify_host_operation_principal(
                &self,
                _state: &RuntimeState,
                _policy: &Policy,
                _action: &Value,
            ) -> Result<()> {
                panic!("verify_host_operation_principal must not route to operator_actions slot")
            }
            fn prepare_coord_collaboration(
                &self,
                _policy: &Policy,
                _record: &Record,
            ) -> Result<()> {
                panic!("prepare_coord_collaboration must not route to operator_actions slot")
            }
            fn prepare_coord_membership(
                &self,
                _policy: &Policy,
                _saved: &Policy,
                _record: &Record,
                _issued: &IssuedAccess,
            ) -> Result<IssuedAccess> {
                panic!("prepare_coord_membership must not route to operator_actions slot")
            }
            fn revoke_collaboration_identity(
                &self,
                _data_dir: &Path,
                _agent_id: &str,
            ) -> std::result::Result<(), crate::Error> {
                panic!("revoke_collaboration_identity must not route to operator_actions slot")
            }
            fn mark_operator_action_interrupted(&self, _result: &mut Value) {
                panic!("mark_operator_action_interrupted must not route to operator_actions slot")
            }
            fn project_retains_review(&self, _policy: &Policy, _record: &Record) -> bool {
                panic!("project_retains_review must not route to operator_actions slot")
            }
            fn operator_action_configuration_revision_current(
                &self,
                _policy: &Policy,
                _action: &Value,
            ) -> Result<bool> {
                panic!(
                    "operator_action_configuration_revision_current must not route to operator_actions slot"
                )
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("policy.toml");
        std::fs::write(&policy_path, "[agents]\n").unwrap();
        let policy = Policy::from_native_path(&policy_path).unwrap();
        let mut config: crate::Config = serde_json::from_value(json!({
            "native_product": true,
            "policy_file": policy_path,
            "data_dir": dir.path().join("data"),
            "listeners": [],
            "admin_port": 0,
            "readiness_file": dir.path().join("ready"),
            "audit_log_path": dir.path().join("audit.jsonl"),
            "flow_store_enabled": false,
            "circuit_breaker_enabled": false,
        }))
        .unwrap();
        config.native_config_dir = Some(dir.path().to_owned());
        let proxy = crate::Proxy::start_with_ports(
            config,
            crate::test_handlers::admin_router,
            crate::test_handlers::http_handler(),
            crate::coord_support::noop_coord(),
            Box::new(crate::proxy_lifecycle::NoopProxyLifecycle),
            default_outcomes(),
            crate::jobs::default_jobs(),
        )
        .await
        .unwrap();
        let state = proxy.runtime_for_test();
        let runtime = state.read().unwrap().clone();
        let writer = runtime.audit().clone();
        let record = writer
            .approvals()
            .submit_with(
                crate::approvals::pending::Authority {
                    action: json!({"kind": "operator_action", "action_id": "desktop.present"}),
                    revision: "rev-1".into(),
                    method: "POST".into(),
                    scheme: "https".into(),
                    port: None,
                    resource_digest: "digest-1".into(),
                    options: vec![crate::approvals::pending::OptionScope {
                        id: "once".into(),
                        effect: "Once".into(),
                        session_id: None,
                        parameters: json!({}),
                    }],
                    expires_at: None,
                    credential_bindings: std::collections::BTreeMap::new(),
                },
                "req-comp",
                &policy,
                &RuntimeApprovalOutcomes,
            )
            .unwrap();

        // Unset slots fall back fail-closed to RuntimeApprovalOutcomes.
        let bare = CompositeApprovalOutcomes::new();
        assert_eq!(bare.signal_response_revision(&policy, &json!({})), None);
        assert!(
            bare.resolve_signal_response(&state, &writer, "id", Decision::Approve, false)
                .is_err()
        );
        assert_eq!(bare.operator_action_preview(&state, &record, false), None);
        assert!(!bare.operator_action_configuration_current(&state, &json!({})));
        assert_eq!(
            bare.desktop_presentation_source_state(&state, &json!({}), "id"),
            None
        );
        assert!(
            bare.resolve_operator_action(&state, &writer, "id", Decision::Approve, None, None)
                .is_err()
        );

        // Explicit slots receive only their owned methods; base methods stay on RuntimeApprovalOutcomes.
        let signals = Arc::new(CountingOutcomes::new());
        let operator_actions = Arc::new(OperatorActionStub {
            previews: AtomicUsize::new(0),
            configs: AtomicUsize::new(0),
            sources: AtomicUsize::new(0),
            resolves: AtomicUsize::new(0),
        });
        let composite = CompositeApprovalOutcomes::new()
            .with_signals(signals.clone())
            .with_operator_actions(operator_actions.clone());

        assert_eq!(
            composite.signal_response_revision(&policy, &json!({})),
            Some("signal-rev-stub".into())
        );
        let sig_res = composite
            .resolve_signal_response(&state, &writer, "sig-1", Decision::Approve, false)
            .unwrap();
        assert_eq!(sig_res.0, 200);
        assert_eq!(signals.signal_revisions.load(Ordering::SeqCst), 1);
        assert_eq!(signals.signal_resolves.load(Ordering::SeqCst), 1);

        assert_eq!(
            composite.operator_action_preview(&state, &record, false),
            Some(json!({"preview": "stub"}))
        );
        assert!(composite.operator_action_configuration_current(&state, &json!({})));
        assert_eq!(
            composite.desktop_presentation_source_state(&state, &json!({}), "id"),
            Some((true, Some("live".into())))
        );
        let op_res = composite
            .resolve_operator_action(&state, &writer, "op-1", Decision::Approve, None, None)
            .unwrap();
        assert_eq!(op_res.0, 200);
        assert_eq!(operator_actions.previews.load(Ordering::SeqCst), 1);
        assert_eq!(operator_actions.configs.load(Ordering::SeqCst), 1);
        assert_eq!(operator_actions.sources.load(Ordering::SeqCst), 1);
        assert_eq!(operator_actions.resolves.load(Ordering::SeqCst), 1);

        // Non-slot method routes to RuntimeApprovalOutcomes (not operator_actions stub, which would panic).
        assert_eq!(
            composite.classify_operator_action(&json!("desktop.present")),
            OperatorActionKind::DesktopPresent
        );

        proxy.shutdown().await;
    }
}
