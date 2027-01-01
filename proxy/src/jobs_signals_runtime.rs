//! Disposable jobs, host-execution target gateway/setup, signals reconciliation,
//! managed policy-feed acquisition, and policy setup layered strictly above
//! `safeyolo-proxy-runtime`.

pub(crate) use safeyolo_proxy::*;

pub mod host_execution;
pub mod jobs;
pub mod policy_feeds;
pub mod policy_setup;
pub mod signals;

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use safeyolo_proxy::{
    Error, Runtime, RuntimeState,
    admin_listener::ListenerTasks,
    admin_support::{AdminBody, Error as AdminError},
    approvals::{
        Result as ApprovalResult,
        network_action::Decision,
        outcome_port::{
            ApprovalOutcomePort, DelegationReviewer, OperatorActionKind, RoomParticipantView,
            RuntimeApprovalOutcomes,
        },
        pending::Record,
    },
    audit::Writer,
    jobs::{JobFuture, JobResult, JobRuntimePort, JobSpec},
    policy::{Policy, delegation::IssuedAccess},
    proxy_lifecycle::{LifecycleFuture, ProxyLifecycle},
};
use serde_json::Value;

/// Concrete [`JobRuntimePort`] executing adopted policy-check jobs and serving
/// authenticated `/admin/jobs/delegate` upgrade requests.
#[derive(Default)]
pub struct JobsSignalsRuntime;

impl JobRuntimePort for JobsSignalsRuntime {
    fn run_check<'a>(
        &'a self,
        config: &'a Path,
        spec: &'a JobSpec,
        input: &'a Path,
        cancel: tokio::sync::watch::Receiver<bool>,
        checks: &'a [String],
    ) -> JobFuture<'a, Result<JobResult, Error>> {
        Box::pin(jobs::run_check(config, spec, input, cancel, checks))
    }

    fn serve_delegation<'a>(
        &'a self,
        request: hyper::Request<hyper::body::Incoming>,
        state: RuntimeState,
        token: &'a str,
        stop: tokio::sync::watch::Receiver<bool>,
        tasks: &'a ListenerTasks,
    ) -> JobFuture<'a, Result<hyper::Response<AdminBody>, AdminError>> {
        Box::pin(jobs::network::serve(request, state, token, stop, tasks))
    }
}

/// Construct the production [`JobRuntimePort`] implementation.
pub fn default_jobs() -> Arc<dyn JobRuntimePort> {
    Arc::new(JobsSignalsRuntime)
}

/// Production [`ProxyLifecycle`] owning host-execution catalogue reconciliation,
/// managed policy-feed refresh, signals reconciliation, scheduled job polling,
/// and Hyperlight job template cleanup. `safeyolo-host-lifecycle` wraps this
/// implementation to add scheduled worker lifecycle and desktop presentation
/// cleanup.
#[derive(Default)]
pub struct JobsSignalsLifecycle {
    feed_refresh: policy_feeds::Refresh,
    signal_follow: signals::Follow,
    job_schedule_follow: jobs::scheduled::Follow,
}

impl ProxyLifecycle for JobsSignalsLifecycle {
    fn recover_work(&self, _state: &RuntimeState) {}

    fn start_background(&mut self, _state: &RuntimeState) -> Result<(), Error> {
        Ok(())
    }

    fn reconcile_catalogues(&self, state: &RuntimeState) -> Result<bool, Error> {
        host_execution::reconcile_catalogues(state)
    }

    fn poll_feeds(&mut self, root: PathBuf) -> LifecycleFuture<'_> {
        Box::pin(async move {
            if let Err(error) = self.feed_refresh.poll(root).await {
                eprintln!("Managed feed refresh: {error}");
            }
        })
    }

    fn reset_feed_refresh(&mut self) {
        self.feed_refresh = policy_feeds::Refresh::default();
    }

    fn poll_signals(
        &mut self,
        root: PathBuf,
        state: RuntimeState,
        ingress_status: Value,
    ) -> LifecycleFuture<'_> {
        Box::pin(async move {
            if let Err(error) = self.signal_follow.poll(root, state, ingress_status).await {
                eprintln!("Signal reconciliation: {error}");
            }
        })
    }

    fn poll_scheduled(&mut self, state: RuntimeState) -> LifecycleFuture<'_> {
        Box::pin(async move {
            if let Err(error) = self.job_schedule_follow.poll(state).await {
                eprintln!("Job schedules: {error}");
            }
        })
    }

    fn reset_signal_follow(&mut self) {
        self.signal_follow = signals::Follow::default();
    }

    fn stop_federation(&mut self) {}

    fn cleanup_job_templates(
        &mut self,
        native_config_path: Option<PathBuf>,
    ) -> LifecycleFuture<'_> {
        Box::pin(async move {
            let Some(config) = native_config_path else {
                return;
            };
            match tokio::task::spawn_blocking(move || jobs::clear_hyperlight_templates(&config))
                .await
            {
                Ok(Ok(())) => {}
                Ok(Err(error)) => eprintln!("Hyperlight template cleanup failed: {error}"),
                Err(error) => eprintln!("Hyperlight template cleanup task failed: {error}"),
            }
        })
    }

    fn stop_coord_delivery(&mut self) -> LifecycleFuture<'_> {
        Box::pin(async {})
    }

    fn shutdown_presentations(&mut self) -> LifecycleFuture<'_> {
        Box::pin(async {})
    }

    fn abort_presentations(&mut self) {}
}

/// Construct the jobs/signals [`ProxyLifecycle`] implementation.
pub fn default_lifecycle() -> Box<dyn ProxyLifecycle> {
    Box::new(JobsSignalsLifecycle::default())
}

/// Production [`ApprovalOutcomePort`] layering signal-response revision checks
/// and resolution above `RuntimeApprovalOutcomes`.
pub struct JobsSignalsApprovalOutcomes;

impl ApprovalOutcomePort for JobsSignalsApprovalOutcomes {
    fn host_operation_revision(&self, policy: &Policy, action: &Value) -> Option<String> {
        RuntimeApprovalOutcomes.host_operation_revision(policy, action)
    }

    fn signal_response_revision(&self, policy: &Policy, action: &Value) -> Option<String> {
        signals::approval_revision(policy, action)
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
        RuntimeApprovalOutcomes.operator_action_preview(state, record, operator_detail)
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
        RuntimeApprovalOutcomes.operator_action_configuration_current(state, action)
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
        RuntimeApprovalOutcomes.desktop_presentation_source_state(state, action, approval_id)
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
        signals::resolve(state, writer, id, decision, delegated)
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
        RuntimeApprovalOutcomes
            .resolve_operator_action(state, writer, id, decision, option, reviewer)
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

/// Construct the jobs/signals [`ApprovalOutcomePort`] implementation.
pub fn default_outcomes() -> Arc<dyn ApprovalOutcomePort> {
    Arc::new(JobsSignalsApprovalOutcomes)
}

#[cfg(test)]
pub(crate) async fn start_proxy(config: Config) -> Result<safeyolo_proxy::Proxy, Error> {
    safeyolo_http_proxy::start_proxy(config).await
}

#[cfg(test)]
pub(crate) fn test_runtime(config: Config, default_via: &str) -> Result<Runtime, Error> {
    Runtime::new_with_ports(
        config,
        default_via,
        None,
        None,
        safeyolo_proxy::coord_support::noop_coord(),
        default_outcomes(),
        default_jobs(),
    )
}

#[cfg(test)]
#[path = "../component-tests/http-proxy.rs"]
mod test_proxy;
#[cfg(test)]
pub(crate) use test_proxy::Proxy;

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/support/runsc_cmdline.rs"]
mod runsc_cmdline;

#[cfg(test)]
mod policy_adoption_tests;
