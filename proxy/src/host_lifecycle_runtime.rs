//! Host sandbox/VM lifecycle, operator actions, desktop/web presentation,
//! Linux host preparation, and host CLI command runtime layered above
//! `safeyolo-proxy-runtime`.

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
pub mod policy_setup;
pub mod subscription_login;
#[doc(hidden)]
pub mod vm_incidents;

use std::{
    future::Future,
    path::Path,
    pin::Pin,
    sync::{Arc, OnceLock},
};

use safeyolo_proxy::{
    Error, Runtime, RuntimeState,
    approvals::{
        Result as ApprovalResult, invalid,
        network_action::Decision,
        outcome_port::{
            ApprovalOutcomePort, DelegationReviewer, OperatorActionKind, RoomParticipantView,
            RuntimeApprovalOutcomes,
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

/// Production [`ProxyLifecycle`] owning scheduled worker lifecycle and desktop
/// presentation cleanup.
#[derive(Default)]
pub struct HostProxyLifecycle {
    lifecycle_follow: host_lifecycle::scheduled::Follow,
}

impl ProxyLifecycle for HostProxyLifecycle {
    fn poll_scheduled(&mut self, state: RuntimeState) -> LifecycleFuture<'_> {
        Box::pin(async move {
            if let Err(error) = self.lifecycle_follow.poll(state).await {
                eprintln!("Worker lifecycle: {error}");
            }
        })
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
/// presentation inspection/execution above `RuntimeApprovalOutcomes`.
pub struct HostApprovalOutcomes;

impl ApprovalOutcomePort for HostApprovalOutcomes {
    fn host_operation_revision(&self, policy: &Policy, action: &Value) -> Option<String> {
        RuntimeApprovalOutcomes.host_operation_revision(policy, action)
    }

    fn signal_response_revision(&self, policy: &Policy, action: &Value) -> Option<String> {
        RuntimeApprovalOutcomes.signal_response_revision(policy, action)
    }

    fn coord_collaboration_revision(&self, policy: &Policy, action: &Value) -> Option<String> {
        RuntimeApprovalOutcomes.coord_collaboration_revision(policy, action)
    }

    fn coord_access_room_basis(&self, policy: &Policy, room_id: &str) -> Option<Value> {
        RuntimeApprovalOutcomes.coord_access_room_basis(policy, room_id)
    }

    fn classify_operator_action(&self, action_id: &Value) -> OperatorActionKind {
        RuntimeApprovalOutcomes.classify_operator_action(action_id)
    }

    fn diagnostic_lifetime_authority(&self, action: &Value) -> Value {
        RuntimeApprovalOutcomes.diagnostic_lifetime_authority(action)
    }

    fn operator_action_remaining_calls(
        &self,
        action: &Value,
        diagnostic_calls: u32,
    ) -> Option<u32> {
        RuntimeApprovalOutcomes.operator_action_remaining_calls(action, diagnostic_calls)
    }

    fn operator_action_agent_result(&self, result: &Value) -> Value {
        RuntimeApprovalOutcomes.operator_action_agent_result(result)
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
        RuntimeApprovalOutcomes.coord_room_participants(policy, room_id)
    }

    fn peer_support_instance_id(&self, identity_root: &Path) -> Option<String> {
        RuntimeApprovalOutcomes.peer_support_instance_id(identity_root)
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
        RuntimeApprovalOutcomes.host_operation_principal_current(runtime, policy, action)
    }

    fn coord_access_issued_effective(&self, policy: &Policy, grant: &IssuedAccess) -> bool {
        RuntimeApprovalOutcomes.coord_access_issued_effective(policy, grant)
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
        RuntimeApprovalOutcomes.coord_collaboration_active_participants(policy, room_id)
    }

    fn resolve_signal_response(
        &self,
        state: &RuntimeState,
        writer: &Writer,
        id: &str,
        decision: Decision,
        delegated: bool,
    ) -> ApprovalResult<(u16, Value)> {
        RuntimeApprovalOutcomes.resolve_signal_response(state, writer, id, decision, delegated)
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
        RuntimeApprovalOutcomes.verify_host_operation_principal(state, policy, action)
    }

    fn prepare_coord_collaboration(&self, policy: &Policy, record: &Record) -> ApprovalResult<()> {
        RuntimeApprovalOutcomes.prepare_coord_collaboration(policy, record)
    }

    fn prepare_coord_membership(
        &self,
        policy: &Policy,
        saved: &Policy,
        record: &Record,
        issued: &IssuedAccess,
    ) -> ApprovalResult<IssuedAccess> {
        RuntimeApprovalOutcomes.prepare_coord_membership(policy, saved, record, issued)
    }

    fn revoke_collaboration_identity(
        &self,
        data_dir: &Path,
        agent_id: &str,
    ) -> std::result::Result<(), Error> {
        RuntimeApprovalOutcomes.revoke_collaboration_identity(data_dir, agent_id)
    }

    fn mark_operator_action_interrupted(&self, result: &mut Value) {
        RuntimeApprovalOutcomes.mark_operator_action_interrupted(result);
    }

    fn project_retains_review(&self, policy: &Policy, record: &Record) -> bool {
        RuntimeApprovalOutcomes.project_retains_review(policy, record)
    }

    fn operator_action_configuration_revision_current(
        &self,
        policy: &Policy,
        action: &Value,
    ) -> ApprovalResult<bool> {
        RuntimeApprovalOutcomes.operator_action_configuration_revision_current(policy, action)
    }
}

/// Construct the production [`ApprovalOutcomePort`] implementation including
/// operator-action and desktop presentation handlers.
pub fn default_outcomes() -> Arc<dyn ApprovalOutcomePort> {
    Arc::new(HostApprovalOutcomes)
}

/// Boxed future returned by the installed `signals::before_work` hook.
pub type SignalsBeforeWorkFuture<'a> = Pin<Box<dyn Future<Output = Result<(), Error>> + Send + 'a>>;

/// Boxed future returned by the installed `policy_feeds::prepare_first_use` hook.
pub type PrepareFirstUseFeedFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + 'a>>;

/// Runtime hooks supplied by the composition root so `safeyolo-host-lifecycle`
/// can invoke `safeyolo-jobs-signals` startup maintenance and first-use feed
/// preparation without depending on it.
#[derive(Clone, Copy)]
pub struct SignalsAndFeedHooks {
    pub stage_startup: fn(&Path, &str, &str) -> Result<(), Error>,
    pub before_work: for<'a> fn(
        &'a Path,
        &'a str,
        host_lifecycle::PolicySource<'a>,
    ) -> SignalsBeforeWorkFuture<'a>,
    pub first_use_source: fn(&Path, &str) -> Result<Value, Error>,
    pub prepare_first_use: for<'a> fn(&'a Path, &'a str, &'a str) -> PrepareFirstUseFeedFuture<'a>,
}

static SIGNALS_AND_FEED_HOOKS: OnceLock<SignalsAndFeedHooks> = OnceLock::new();

/// Install the signals and policy-feed hooks once; subsequent calls are no-ops.
pub fn install_signals_and_feed_hooks(hooks: SignalsAndFeedHooks) {
    let _ = SIGNALS_AND_FEED_HOOKS.set(hooks);
}

pub(crate) mod signals {
    use std::path::Path;

    use serde_json::json;

    use super::{Error, SIGNALS_AND_FEED_HOOKS, host_lifecycle};

    fn write_empty_startup_maintenance(
        root: &Path,
        agent: &str,
        run_id: &str,
    ) -> Result<(), Error> {
        let path = root
            .join("agents")
            .join(agent)
            .join("config-share/startup-maintenance.json");
        std::fs::create_dir_all(
            path.parent()
                .ok_or("signal state has no parent directory")?,
        )?;
        super::guest_commands::write_json(
            &path,
            &json!({"run_id": run_id, "rules": [], "allowed": true}),
        )
    }

    pub(crate) fn stage_startup(root: &Path, agent: &str, run_id: &str) -> Result<(), Error> {
        if let Some(hooks) = SIGNALS_AND_FEED_HOOKS.get() {
            return (hooks.stage_startup)(root, agent, run_id);
        }
        if root.join("signals.toml").try_exists()? {
            return Err("signals hooks are not installed".into());
        }
        write_empty_startup_maintenance(root, agent, run_id)
    }

    pub(crate) async fn before_work(
        root: &Path,
        agent: &str,
        source: host_lifecycle::PolicySource<'_>,
    ) -> Result<(), Error> {
        if let Some(hooks) = SIGNALS_AND_FEED_HOOKS.get() {
            return (hooks.before_work)(root, agent, source).await;
        }
        if root.join("signals.toml").try_exists()? {
            return Err("signals hooks are not installed".into());
        }
        Ok(())
    }
}

pub(crate) mod policy_feeds {
    use std::path::Path;

    use serde_json::Value;

    use super::{Error, SIGNALS_AND_FEED_HOOKS};

    pub(crate) fn first_use_source(root: &Path, name: &str) -> Result<Value, Error> {
        let hooks = SIGNALS_AND_FEED_HOOKS
            .get()
            .ok_or("policy feed acquisition hooks are not installed")?;
        (hooks.first_use_source)(root, name)
    }

    pub(crate) async fn prepare_first_use(
        root: &Path,
        name: &str,
        expected: &str,
    ) -> Result<Value, Error> {
        let hooks = SIGNALS_AND_FEED_HOOKS
            .get()
            .ok_or("policy feed acquisition hooks are not installed")?;
        (hooks.prepare_first_use)(root, name, expected).await
    }
}

#[cfg(test)]
mod signals_and_feed_hooks_tests {
    use super::*;

    #[tokio::test]
    async fn uninstalled_signals_hooks_fail_closed_when_signals_toml_exists() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("signals.toml"), "").unwrap();

        let stage_err = signals::stage_startup(dir.path(), "alice", "run-1").unwrap_err();
        assert!(
            stage_err.to_string().contains("signals hooks"),
            "unexpected stage_startup error: {stage_err}"
        );

        let before_err =
            signals::before_work(dir.path(), "alice", host_lifecycle::PolicySource::Saved)
                .await
                .unwrap_err();
        assert!(
            before_err.to_string().contains("signals hooks"),
            "unexpected before_work error: {before_err}"
        );
    }

    #[tokio::test]
    async fn uninstalled_policy_feed_hooks_always_fail_closed() {
        let dir = tempfile::tempdir().unwrap();

        let source_err = policy_feeds::first_use_source(dir.path(), "hagezi").unwrap_err();
        assert!(
            source_err
                .to_string()
                .contains("policy feed acquisition hooks"),
            "unexpected first_use_source error: {source_err}"
        );

        let prepare_err = policy_feeds::prepare_first_use(dir.path(), "hagezi", "sha256:00")
            .await
            .unwrap_err();
        assert!(
            prepare_err
                .to_string()
                .contains("policy feed acquisition hooks"),
            "unexpected prepare_first_use error: {prepare_err}"
        );
    }

    #[test]
    fn stage_startup_without_signals_toml_writes_allowed_maintenance_gate() {
        let dir = tempfile::tempdir().unwrap();
        signals::stage_startup(dir.path(), "alice", "run-42").unwrap();
        let path = dir
            .path()
            .join("agents/alice/config-share/startup-maintenance.json");
        let saved: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved["run_id"], "run-42");
        assert_eq!(saved["rules"], serde_json::json!([]));
        assert_eq!(saved["allowed"], true);
    }
}

#[cfg(test)]
#[path = "host_lifecycle_runtime/active_policy_tests.rs"]
mod active_policy_tests;
