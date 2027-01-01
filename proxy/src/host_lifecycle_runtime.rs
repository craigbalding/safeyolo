//! Host sandbox/VM lifecycle, operator actions, desktop/web presentation,
//! Linux host preparation, and host CLI command runtime layered above
//! `safeyolo-proxy-runtime`.

pub(crate) use safeyolo_jobs_signals::{policy_setup, signals};
pub(crate) use safeyolo_proxy::*;

mod client_observations;
pub mod codex_package;
#[path = "host_lifecycle_runtime/coord_supervisor_runtime.rs"]
pub mod coord_supervisor;
pub(crate) mod desktop_diagnostics;
#[doc(hidden)]
pub mod desktop_present;
pub mod desktop_preview;
pub(crate) mod desktop_session;
#[doc(hidden)]
#[path = "host_lifecycle_runtime/host_agents_runtime.rs"]
pub mod host_agents;
#[doc(hidden)]
pub mod host_boot;
#[doc(hidden)]
pub mod host_client_auth;
pub mod host_commands;
pub(crate) mod host_harness;
#[doc(hidden)]
pub mod host_launch;
#[doc(hidden)]
pub mod host_lifecycle;
#[doc(hidden)]
pub mod host_mounts;
pub mod host_package;
pub(crate) mod host_sudo;
pub mod instance;
pub mod kernel_kfence;
pub(crate) mod kernel_vmcore;
#[path = "host_lifecycle_runtime/linux_host_runtime.rs"]
pub mod linux_host;
#[cfg(target_os = "macos")]
mod macos_mounts;
#[cfg(any(target_os = "macos", test))]
mod macos_share_warning;
#[doc(hidden)]
pub mod operator_actions;
pub mod subscription_login;
#[doc(hidden)]
pub mod vm_incidents;

use std::{path::Path, path::PathBuf, sync::Arc};

use safeyolo_jobs_signals::{JobsSignalsApprovalOutcomes, JobsSignalsLifecycle};
use safeyolo_proxy::{
    Error, Runtime, RuntimeState,
    approvals::{
        Result as ApprovalResult, invalid,
        network_action::Decision,
        outcome_port::{
            ApprovalOutcomePort, DelegationReviewer, OperatorActionKind, RoomParticipantView,
        },
        pending::Record,
    },
    audit::Writer,
    policy::{Policy, delegation::IssuedAccess},
    proxy_lifecycle::{LifecycleFuture, ProxyLifecycle},
};
use serde_json::Value;

/// Run the bounded PID-1/shared-home diagnostic without guest SSH.
pub fn recover_guest_probe(
    root: &Path,
    name: &str,
    timeout: std::time::Duration,
) -> Result<Value, Error> {
    host_lifecycle::recover_guest_probe(root, name, timeout)
}

/// Production [`ProxyLifecycle`] layering scheduled worker lifecycle and
/// desktop presentation cleanup above `safeyolo_jobs_signals::JobsSignalsLifecycle`.
/// `safeyolo-coord-runtime` wraps this implementation to add Coord work
/// recovery, federation, and outbox delivery.
#[derive(Default)]
pub struct HostProxyLifecycle {
    inner: JobsSignalsLifecycle,
    lifecycle_follow: host_lifecycle::scheduled::Follow,
}

impl ProxyLifecycle for HostProxyLifecycle {
    fn recover_work(&self, state: &RuntimeState) {
        self.inner.recover_work(state);
    }

    fn start_background(&mut self, state: &RuntimeState) -> Result<(), Error> {
        self.inner.start_background(state)
    }

    fn reconcile_catalogues(&self, state: &RuntimeState) -> Result<bool, Error> {
        self.inner.reconcile_catalogues(state)
    }

    fn poll_feeds(&mut self, root: PathBuf) -> LifecycleFuture<'_> {
        self.inner.poll_feeds(root)
    }

    fn reset_feed_refresh(&mut self) {
        self.inner.reset_feed_refresh();
    }

    fn poll_signals(
        &mut self,
        root: PathBuf,
        state: RuntimeState,
        ingress_status: Value,
    ) -> LifecycleFuture<'_> {
        self.inner.poll_signals(root, state, ingress_status)
    }

    fn poll_scheduled(&mut self, state: RuntimeState) -> LifecycleFuture<'_> {
        Box::pin(async move {
            if let Err(error) = self.lifecycle_follow.poll(state.clone()).await {
                eprintln!("Worker lifecycle: {error}");
            }
            self.inner.poll_scheduled(state).await;
        })
    }

    fn reset_signal_follow(&mut self) {
        self.inner.reset_signal_follow();
    }

    fn stop_federation(&mut self) {
        self.inner.stop_federation();
    }

    fn cleanup_job_templates(
        &mut self,
        native_config_path: Option<PathBuf>,
    ) -> LifecycleFuture<'_> {
        self.inner.cleanup_job_templates(native_config_path)
    }

    fn stop_coord_delivery(&mut self) -> LifecycleFuture<'_> {
        self.inner.stop_coord_delivery()
    }

    fn shutdown_presentations(&mut self) -> LifecycleFuture<'_> {
        Box::pin(async move {
            desktop_present::shutdown().await;
        })
    }

    fn abort_presentations(&mut self) {
        desktop_present::abort();
    }
}

/// Construct the host-lifecycle [`ProxyLifecycle`] implementation.
pub fn default_lifecycle() -> Box<dyn ProxyLifecycle> {
    Box::new(HostProxyLifecycle::default())
}

/// Production [`ApprovalOutcomePort`] layering operator-action and desktop
/// presentation inspection/execution above `JobsSignalsApprovalOutcomes`.
pub struct HostApprovalOutcomes;

impl ApprovalOutcomePort for HostApprovalOutcomes {
    fn host_operation_revision(&self, policy: &Policy, action: &Value) -> Option<String> {
        JobsSignalsApprovalOutcomes.host_operation_revision(policy, action)
    }

    fn signal_response_revision(&self, policy: &Policy, action: &Value) -> Option<String> {
        JobsSignalsApprovalOutcomes.signal_response_revision(policy, action)
    }

    fn coord_collaboration_revision(&self, policy: &Policy, action: &Value) -> Option<String> {
        JobsSignalsApprovalOutcomes.coord_collaboration_revision(policy, action)
    }

    fn coord_access_room_basis(&self, policy: &Policy, room_id: &str) -> Option<Value> {
        JobsSignalsApprovalOutcomes.coord_access_room_basis(policy, room_id)
    }

    fn classify_operator_action(&self, action_id: &Value) -> OperatorActionKind {
        JobsSignalsApprovalOutcomes.classify_operator_action(action_id)
    }

    fn diagnostic_lifetime_authority(&self, action: &Value) -> Value {
        JobsSignalsApprovalOutcomes.diagnostic_lifetime_authority(action)
    }

    fn operator_action_remaining_calls(
        &self,
        action: &Value,
        diagnostic_calls: u32,
    ) -> Option<u32> {
        JobsSignalsApprovalOutcomes.operator_action_remaining_calls(action, diagnostic_calls)
    }

    fn operator_action_agent_result(&self, result: &Value) -> Value {
        JobsSignalsApprovalOutcomes.operator_action_agent_result(result)
    }

    fn operator_action_preview(
        &self,
        state: &RuntimeState,
        record: &Record,
        operator_detail: bool,
    ) -> Option<Value> {
        operator_actions::preview(state, record, operator_detail)
    }

    fn coord_room_participants(
        &self,
        policy: &Policy,
        room_id: &str,
    ) -> Option<Vec<RoomParticipantView>> {
        JobsSignalsApprovalOutcomes.coord_room_participants(policy, room_id)
    }

    fn peer_support_instance_id(&self, identity_root: &Path) -> Option<String> {
        JobsSignalsApprovalOutcomes.peer_support_instance_id(identity_root)
    }

    fn operator_action_configuration_current(&self, state: &RuntimeState, action: &Value) -> bool {
        operator_actions::configuration_current(state, action)
    }

    fn host_operation_principal_current(
        &self,
        runtime: &Runtime,
        policy: &Policy,
        action: &Value,
    ) -> bool {
        JobsSignalsApprovalOutcomes.host_operation_principal_current(runtime, policy, action)
    }

    fn coord_access_issued_effective(&self, policy: &Policy, grant: &IssuedAccess) -> bool {
        JobsSignalsApprovalOutcomes.coord_access_issued_effective(policy, grant)
    }

    fn desktop_presentation_source_state(
        &self,
        state: &RuntimeState,
        action: &Value,
        approval_id: &str,
    ) -> Option<(bool, Option<String>)> {
        let path = operator_actions::config_path(state).ok()?;
        safeyolo_proxy::host_platform::with_config(path, || {
            desktop_present::source_state(&operator_actions::publication_key(action)?, approval_id)
        })
    }

    fn coord_collaboration_active_participants(
        &self,
        policy: &Policy,
        room_id: &str,
    ) -> ApprovalResult<Vec<String>> {
        JobsSignalsApprovalOutcomes.coord_collaboration_active_participants(policy, room_id)
    }

    fn resolve_signal_response(
        &self,
        state: &RuntimeState,
        writer: &Writer,
        id: &str,
        decision: Decision,
        delegated: bool,
    ) -> ApprovalResult<(u16, Value)> {
        JobsSignalsApprovalOutcomes.resolve_signal_response(state, writer, id, decision, delegated)
    }

    fn resolve_operator_action(
        &self,
        state: &RuntimeState,
        writer: &Writer,
        id: &str,
        decision: Decision,
        option: Option<&str>,
        reviewer: Option<&DelegationReviewer>,
    ) -> ApprovalResult<(u16, Value)> {
        let caller = reviewer
            .map(|reviewer| {
                serde_json::from_value::<safeyolo_proxy::peer_support::Caller>(
                    reviewer.caller.clone(),
                )
                .map(|caller| (caller, reviewer.delegation.as_str()))
            })
            .transpose()
            .map_err(|_| invalid("reviewer identity unavailable"))?;
        let caller_ref = caller
            .as_ref()
            .map(|(caller, delegation)| (caller, *delegation));
        operator_actions::resolve(state, writer, id, decision, option, caller_ref)
    }

    fn verify_host_operation_principal(
        &self,
        state: &RuntimeState,
        policy: &Policy,
        action: &Value,
    ) -> ApprovalResult<()> {
        JobsSignalsApprovalOutcomes.verify_host_operation_principal(state, policy, action)
    }

    fn prepare_coord_collaboration(&self, policy: &Policy, record: &Record) -> ApprovalResult<()> {
        JobsSignalsApprovalOutcomes.prepare_coord_collaboration(policy, record)
    }

    fn prepare_coord_membership(
        &self,
        policy: &Policy,
        saved: &Policy,
        record: &Record,
        issued: &IssuedAccess,
    ) -> ApprovalResult<IssuedAccess> {
        JobsSignalsApprovalOutcomes.prepare_coord_membership(policy, saved, record, issued)
    }

    fn revoke_collaboration_identity(
        &self,
        data_dir: &Path,
        agent_id: &str,
    ) -> std::result::Result<(), Error> {
        JobsSignalsApprovalOutcomes.revoke_collaboration_identity(data_dir, agent_id)
    }

    fn mark_operator_action_interrupted(&self, result: &mut Value) {
        JobsSignalsApprovalOutcomes.mark_operator_action_interrupted(result);
    }

    fn project_retains_review(&self, policy: &Policy, record: &Record) -> bool {
        JobsSignalsApprovalOutcomes.project_retains_review(policy, record)
    }

    fn operator_action_configuration_revision_current(
        &self,
        policy: &Policy,
        action: &Value,
    ) -> ApprovalResult<bool> {
        JobsSignalsApprovalOutcomes.operator_action_configuration_revision_current(policy, action)
    }
}

/// Construct the production [`ApprovalOutcomePort`] implementation including
/// operator-action and desktop presentation handlers.
pub fn default_outcomes() -> Arc<dyn ApprovalOutcomePort> {
    Arc::new(HostApprovalOutcomes)
}

#[cfg(test)]
#[path = "host_lifecycle_runtime/active_policy_tests.rs"]
mod active_policy_tests;
