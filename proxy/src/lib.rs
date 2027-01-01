//! SafeYolo proxy: trusted per-agent UDS ingress, HTTP/TLS and admitted CONNECT
//! streams. Policy, credential and content controls run natively in this process.

#[doc(hidden)]
pub mod active_requests;
pub mod admin_support;
extern crate self as safeyolo_proxy;
#[doc(hidden)]
pub mod admin_listener;
pub mod admin_shield;
pub mod agent_activity;
pub mod approvals;
pub mod audit;
#[doc(hidden)]
pub mod circuit_runtime;
pub use circuit_runtime::now as circuit_time;
pub mod circuits;
pub use safeyolo_coord_client::coding_client;
pub use safeyolo_observations::proxy_latency;
pub use safeyolo_operator_cli::{calendar_time, cli_spec};
#[doc(hidden)]
pub mod command_centre;
#[doc(hidden)]
pub mod config;
#[doc(hidden)]
pub mod connection_events;
#[doc(hidden)]
pub mod connection_tasks;
pub use safeyolo_coord_client::coord_acp_attention;
pub use safeyolo_coord_client::coord_claude_attention;
pub use safeyolo_coord_client::coord_codex_attention;
pub use safeyolo_policy::contracts;
pub mod coord_rooms;
pub use safeyolo_coord_client::coord_setup;
pub mod coord_supervisor;
pub mod coord_support;
#[doc(hidden)]
pub use safeyolo_coord_client::coord_tools;
pub mod credential_guard;
pub(crate) use safeyolo_credentials::hmac as credential_hmac;
pub mod credential_injection;
pub mod credential_resolver;
pub mod credential_source;
#[doc(hidden)]
pub mod credential_text;
pub use safeyolo_credentials::store as credentials;
#[doc(hidden)]
#[path = "desktop_present_core.rs"]
pub mod desktop_present;
pub mod dispatch;
pub mod external_ingress;
pub mod factory;
#[doc(hidden)]
pub mod flow_recorder;
pub use safeyolo_flow_store as flow_store;
#[doc(hidden)]
pub mod flow_writer;
pub mod github_git;
pub mod grants;
pub mod guest_acquisition;
pub use safeyolo_guest_archive::guest_oci;
pub use safeyolo_host_platform::guest_commands;
#[doc(hidden)]
pub mod host_agents;
#[doc(hidden)]
#[path = "host_boot_core.rs"]
pub mod host_boot;
#[path = "host_commands_core.rs"]
pub mod host_commands;
#[doc(hidden)]
pub mod host_events;
#[path = "host_execution_core.rs"]
pub mod host_execution;
#[doc(hidden)]
#[path = "host_lifecycle_core.rs"]
pub mod host_lifecycle;
#[doc(hidden)]
#[path = "host_mounts_core.rs"]
pub mod host_mounts;
pub mod host_root;
#[doc(hidden)]
pub mod host_runs;
#[path = "instance_core.rs"]
pub mod instance;
pub mod linux_host;
pub mod observations;
pub mod operator_output;
pub mod operator_views;
mod packet_capture;
pub use safeyolo_operator_cli::decision_record;
pub use safeyolo_operator_cli::terminal_input;
pub mod decision_assessment;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod heap_release;
#[doc(hidden)]
#[path = "vm_incidents_core.rs"]
pub mod vm_incidents;
pub use safeyolo_inspection::host_names;
mod declaration_clock;
#[doc(hidden)]
pub mod host_platform;
pub mod http_support;
pub use declaration_clock::declaration_time;
pub mod tls_client;
pub use safeyolo_inspection as inspection;
pub use safeyolo_inspection::http_content;
#[path = "jobs_core.rs"]
pub mod jobs;
#[doc(hidden)]
#[path = "kernel_kfence_core.rs"]
pub mod kernel_kfence;
pub mod memory_monitor;
#[doc(hidden)]
pub mod memory_runtime;
pub use safeyolo_observations::metrics;
pub mod native_client;
pub mod native_config;
#[cfg(test)]
mod native_config_tests;
pub mod network_guard;
pub mod oauth;
#[doc(hidden)]
#[path = "operator_actions/core.rs"]
pub mod operator_actions;
#[doc(hidden)]
pub mod operator_events;
#[doc(hidden)]
pub mod operator_stats;
#[doc(hidden)]
pub mod peer_support;
pub mod policy;
#[path = "policy_feeds_core.rs"]
pub mod policy_feeds;
#[doc(hidden)]
pub mod policy_runtime;
pub mod project;
#[doc(hidden)]
pub mod prompt_injection;
pub mod proxy_lifecycle;
pub use safeyolo_python_json as python_json;
#[doc(hidden)]
pub mod expiring_access;
#[doc(hidden)]
pub mod python_text;
pub use safeyolo_coord_client::repo_map;
pub mod request_logger;
#[doc(hidden)]
pub mod request_trace;
#[cfg(all(any(test, feature = "runtime-tests"), target_os = "linux"))]
#[path = "../tests/support/runsc_cmdline.rs"]
mod runsc_cmdline;
mod security_indicators;
pub mod services;
pub use safeyolo_coord_client::ssh_proxy;
pub mod startup_timings;
#[path = "subscription_login_core.rs"]
pub mod subscription_login;
#[doc(hidden)]
pub mod tailnet;
pub mod tasks;
pub mod test_context;
#[cfg(any(test, feature = "runtime-tests"))]
#[doc(hidden)]
pub mod test_owned_endpoint;
#[doc(hidden)]
pub mod tls;
mod tls_identity;
pub use safeyolo_request_trace as trace;
#[doc(hidden)]
pub use safeyolo_traffic_view as traffic_view;
#[doc(hidden)]
pub mod tunnels;
pub use safeyolo_traffic_view::ws as websocket;
mod websocket_relay;

pub use config::{AgentListener, CollaborationConfig, Config, Inspection};

use std::{
    collections::HashMap,
    io::Write,
    os::unix::fs::{FileTypeExt, MetadataExt},
    os::unix::io::AsRawFd,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use ring::digest::{SHA256, digest};
use serde_json::{Value, json};
use tokio::{
    net::UnixListener,
    sync::watch,
    task::{JoinHandle, JoinSet},
};

pub type Error = Box<dyn std::error::Error + Send + Sync>;

static BUILD_REVISION: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
static DEFINITION_VERSION: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();

/// Each executable supplies its source identity without recompiling the runtime.
pub fn set_build_revision(revision: &'static str) {
    BUILD_REVISION
        .set(revision)
        .expect("build revision already selected");
}

pub fn build_revision() -> &'static str {
    BUILD_REVISION.get().copied().unwrap_or("unknown")
}

pub fn build_profile() -> &'static str {
    env!("SAFEYOLO_BUILD_PROFILE")
}

/// Each executable supplies its definition digest without recompiling the runtime.
pub fn set_definition_version(version: &'static str) {
    DEFINITION_VERSION
        .set(version)
        .expect("definition version already selected");
}

pub fn definition_version() -> &'static str {
    DEFINITION_VERSION.get().copied().unwrap_or("unknown")
}
pub type RuntimeState = Arc<RwLock<Arc<Runtime>>>;
pub type UpgradeTasks = Arc<connection_tasks::ConnectionTasks>;

/// Acquire the published policy without retaining a runtime lock. Its identity
/// root and shared budgets stay bound to the owning runtime. Acquire again at
/// an existing authorization check after a wait or I/O.
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "Consumers migrate in the separate #2096 children."
    )
)]
pub fn active_policy(state: &RuntimeState) -> Result<Arc<policy::Policy>, Error> {
    // DOC: docs/DEVELOPERS.md
    state
        .read()
        .map_err(|_| "runtime lock is unavailable")?
        .policy
        .clone()
        .ok_or_else(|| "active policy is unavailable".into())
}

/// Errors returned while preparing a task overlay for the process-owned
/// runtime snapshot. The registry is changed only after policy and detector
/// preparation have succeeded.
pub enum TaskPolicyActivationError {
    Unavailable,
    Invalid,
    Registry(tasks::Error),
}

/// Register a raw document through the same process state lock used by task
/// activation. Registration alone intentionally leaves the active generation
/// unchanged.
pub fn register_task(
    state: &RuntimeState,
    task_id: &str,
    document: Value,
) -> Result<tasks::Upsert, TaskPolicyActivationError> {
    let current = state
        .write()
        .map_err(|_| TaskPolicyActivationError::Unavailable)?;
    current
        .tasks
        .upsert(task_id, document)
        .map_err(TaskPolicyActivationError::Registry)
}

/// Owns the process boundary at which a newly persisted vault snapshot becomes
/// active. Refresh publication is rejected after shutdown begins, while the
/// vault rollback callback remains allowed to restore the prior active view.
#[derive(Clone, Default)]
struct CredentialActivation {
    closing: Arc<AtomicBool>,
    active: Arc<Mutex<Vec<credentials::CredentialMetadata>>>,
}

/// Process-owned operator mode switches.  The native admin facade mutates this
/// shared snapshot so a mode change reaches existing agent connections and
/// survives ordinary Runtime publications/reloads.
#[derive(Clone)]
pub struct OperatorModes {
    network_block: Arc<AtomicBool>,
    credential_block: Arc<AtomicBool>,
    pattern_request: Arc<AtomicBool>,
    pattern_response: Arc<AtomicBool>,
    pattern_websocket_request: Arc<AtomicBool>,
    pattern_websocket_response: Arc<AtomicBool>,
}

impl OperatorModes {
    fn from_config(config: &Config) -> Self {
        let inspection = config.inspection.as_ref();
        Self {
            network_block: Arc::new(AtomicBool::new(config.network_guard_block)),
            credential_block: Arc::new(AtomicBool::new(config.credential_guard_block())),
            pattern_request: Arc::new(AtomicBool::new(
                inspection.is_some_and(|value| value.block_request),
            )),
            pattern_response: Arc::new(AtomicBool::new(
                inspection.is_some_and(|value| value.block_response),
            )),
            pattern_websocket_request: Arc::new(AtomicBool::new(
                inspection.is_some_and(|value| value.block_websocket_request),
            )),
            pattern_websocket_response: Arc::new(AtomicBool::new(
                inspection.is_some_and(|value| value.block_websocket_response),
            )),
        }
    }

    pub fn set(&self, addon: &str, block: bool) -> Option<()> {
        match addon {
            "network-guard" => self.network_block.store(block, Ordering::Release),
            "credential-guard" => self.credential_block.store(block, Ordering::Release),
            "pattern-scanner" => {
                self.pattern_request.store(block, Ordering::Release);
                self.pattern_response.store(block, Ordering::Release);
                self.pattern_websocket_request
                    .store(block, Ordering::Release);
                self.pattern_websocket_response
                    .store(block, Ordering::Release);
            }
            _ => return None,
        }
        Some(())
    }

    pub fn network_block(&self) -> bool {
        self.network_block.load(Ordering::Acquire)
    }

    pub fn credential_block(&self) -> bool {
        self.credential_block.load(Ordering::Acquire)
    }

    pub fn options(&self, addon: &str) -> Option<Vec<(&'static str, bool)>> {
        Some(match addon {
            "network-guard" => vec![("network_guard_block", self.network_block())],
            "credential-guard" => vec![("credguard_block", self.credential_block())],
            "pattern-scanner" => {
                let flags = self.flags();
                vec![
                    ("pattern_block_request", flags[0]),
                    ("pattern_block_response", flags[1]),
                    ("pattern_block_websocket_request", flags[2]),
                    ("pattern_block_websocket_response", flags[3]),
                ]
            }
            _ => return None,
        })
    }

    pub fn flags(&self) -> [bool; 4] {
        [
            self.pattern_request.load(Ordering::Acquire),
            self.pattern_response.load(Ordering::Acquire),
            self.pattern_websocket_request.load(Ordering::Acquire),
            self.pattern_websocket_response.load(Ordering::Acquire),
        ]
    }
}
impl CredentialActivation {
    fn activate(
        &self,
        phase: credentials::ActivationPhase,
        metadata: &[credentials::CredentialMetadata],
    ) -> std::result::Result<(), ()> {
        if phase == credentials::ActivationPhase::Candidate && self.closing.load(Ordering::Acquire)
        {
            // Every candidate is independently transactional. Rollback is
            // allowed for each rejected candidate, including concurrent ones.
            return Err(());
        }
        let Ok(mut active) = self.active.lock() else {
            return Err(());
        };
        *active = metadata.to_vec();
        Ok(())
    }
    fn close(&self) {
        self.closing.store(true, Ordering::Release);
    }
}

#[derive(Clone)]
pub struct ConnectionIdentity {
    agent_id: String,
    authorization_principal: Option<String>,
    policy_checks: Vec<String>,
    run: Option<host_runs::AgentRun>,
    connection_id: String,
    source_id: Option<String>,
    ingress_binding: Option<String>,
}

impl ConnectionIdentity {
    pub fn agent_id(&self) -> &str {
        &self.agent_id
    }
    pub fn authorization_principal(&self) -> &Option<String> {
        &self.authorization_principal
    }
    pub fn policy_checks(&self) -> &[String] {
        &self.policy_checks
    }
    pub fn run(&self) -> &Option<host_runs::AgentRun> {
        &self.run
    }
    pub fn connection_id(&self) -> &str {
        &self.connection_id
    }
    pub fn source_id(&self) -> &Option<String> {
        &self.source_id
    }
    pub fn ingress_binding(&self) -> &Option<String> {
        &self.ingress_binding
    }

    #[cfg(any(test, feature = "runtime-tests"))]
    pub fn for_test(
        agent_id: String,
        authorization_principal: Option<String>,
        policy_checks: Vec<String>,
        run: Option<host_runs::AgentRun>,
        connection_id: String,
        source_id: Option<String>,
        ingress_binding: Option<String>,
    ) -> Self {
        Self {
            agent_id,
            authorization_principal,
            policy_checks,
            run,
            connection_id,
            source_id,
            ingress_binding,
        }
    }

    pub fn ingress(&self) -> String {
        self.ingress_binding
            .as_ref()
            .map_or_else(|| "agent-uds".into(), |name| format!("switchboard/{name}"))
    }

    pub fn request_agent(&self) -> Option<&str> {
        if let Some(principal) = &self.authorization_principal {
            return Some(principal);
        }
        let agent = self.agent_id.trim();
        (!agent.is_empty() && !matches!(agent, "unknown" | "default")).then_some(agent)
    }

    pub fn request_identity(&self) -> network_guard::Identity<'_> {
        if let Some(principal) = &self.authorization_principal {
            return network_guard::Identity::Resolved(principal);
        }
        if let Some(run) = &self.run {
            return network_guard::Identity::Current(run);
        }
        self.request_agent().map_or(
            network_guard::Identity::Unavailable,
            network_guard::Identity::Resolved,
        )
    }

    pub fn current_agent_run(&self) -> Option<&host_runs::AgentRun> {
        self.authorization_principal
            .is_none()
            .then_some(self.run.as_ref())
            .flatten()
    }

    pub fn audit_attribution(&self) -> audit::Attribution {
        if let Some(principal) = &self.authorization_principal {
            return audit::Attribution {
                evidence_owner: Some(self.agent_id.clone()),
                trusted_transport_identity: Some(self.agent_id.clone()),
                initiator: Some(audit::Initiator::Unknown),
                status: Some(audit::AttributionStatus::Delegated),
                provenance: Some(
                    json!({"transport_source":"uds", "job_run":self.run,
                    "authorization_principal":principal})
                    .into(),
                ),
            };
        }
        let agent = self.request_agent();
        audit::Attribution {
            evidence_owner: agent.map(str::to_owned),
            trusted_transport_identity: agent.map(str::to_owned),
            initiator: Some(if self.ingress_binding.is_some() {
                audit::Initiator::External
            } else {
                audit::Initiator::Unknown
            }),
            status: Some(if agent.is_some() {
                audit::AttributionStatus::Resolved
            } else {
                audit::AttributionStatus::Unavailable
            }),
            provenance: Some(
                match (agent, self.ingress_binding.as_ref()) {
                    (Some(agent), Some(binding)) => serde_json::json!({
                        "transport_source": "uds", "ingress_transport": "tcp", "ingress": self.ingress(),
                        "uds_agent": agent,
                        "binding": binding, "selected_agent": agent,
                    }),
                    (Some(agent), None) => serde_json::json!({
                        "transport_source": "uds",
                        "uds_agent": agent.chars().take(128).collect::<String>(),
                    }),
                    (None, _) => serde_json::json!({"reason":"no_trusted_identity"}),
                }
                .into(),
            ),
        }
    }

    /// Correlate request observations with the accepted listener identity.
    /// The connection ID is transport-owned, never supplied by request headers.
    pub fn request_event(
        &self,
        name: &str,
        kind: audit::Kind,
        request_id: &str,
        summary: impl Into<String>,
        mut details: Value,
    ) -> audit::Event {
        let mut event = audit::Event::new(name, kind, audit::Severity::Low, summary);
        event.agent = self.request_agent().map(str::to_owned);
        event.request_id = Some(request_id.to_owned());
        event.host = details
            .get("host")
            .and_then(Value::as_str)
            .map(str::to_owned);
        event.attribution = Some(self.audit_attribution());
        details["connection_id"] = json!(self.connection_id);
        event.details = details.into();
        event
    }
}

#[derive(Clone)]
pub struct Runtime {
    pub config: Config,
    parent: Option<config::ParentProxy>,
    #[doc(hidden)]
    pub tls: Option<Arc<rustls::ClientConfig>>,
    tls_h2: Option<Arc<rustls::ClientConfig>>,
    http: Arc<dyn http_support::HttpHandler>,
    certificate_authority: Option<Arc<tls::CertificateAuthority>>,
    /// Live operator updates replace this set without rebuilding listeners.
    /// A connection copies its match before relaying, so later updates do not
    /// change an already-admitted session.
    passthrough: Arc<RwLock<tunnels::Passthrough>>,
    scanner: inspection::Scanner,
    pub policy: Option<Arc<policy::Policy>>,
    /// Lazy, process-owned vault and refresh flights. Only credential consumers
    /// load it; Runtime publication never reads or unlocks credential storage.
    gateway_vault: GatewayVault,
    credential_activation: CredentialActivation,
    operator_modes: Arc<OperatorModes>,
    /// One process-owned store for contract bindings and risky grants. Clones
    /// share reservations; reloads reconcile its durable view before publish.
    pub gateway_grants: Option<grants::Store>,
    gateway_grant_view: Option<grants::PublishedGrants>,
    /// Serialize project admission through durable effect recording. This is
    /// process-local; Docker's other administrators retain their own access.
    docker_projects: Arc<tokio::sync::Mutex<()>>,
    /// Keep cancelled check cleanup joined across policy reload and shutdown.
    check_tasks: Arc<std::sync::Mutex<tokio::task::JoinSet<()>>>,
    credential_guard: Option<credential_guard::CredentialGuard>,
    credential_key_empty: bool,
    #[doc(hidden)]
    pub tasks: tasks::Registry,
    pub service_mutations: admin_support::ServiceMutationOwner,
    /// Failed catalogue attempts must remain visible while accepted policy stays active.
    pub service_reload: Arc<RwLock<services::CatalogReload>>,
    admin_address: Option<std::net::SocketAddr>,
    operator_event_address: Option<std::net::SocketAddr>,
    operator_feed_health: Arc<std::sync::Mutex<operator_events::Health>>,
    configuration_revision: uuid::Uuid,
    #[doc(hidden)]
    pub admin_shield: admin_shield::AdminShield,
    network_guard: network_guard::NetworkGuard,
    circuits: circuits::CircuitBreaker,
    pub test_context: test_context::TestContext,
    #[doc(hidden)]
    pub flow_recorder: Arc<flow_recorder::FlowRecorder>,
    pub traffic_view: Arc<traffic_view::TrafficView>,
    pub audit: Arc<audit::Writer>,
    pub connection_events: Option<Arc<connection_events::ConnectionEvents>>,
    active_requests: Arc<active_requests::ActiveRequests>,
    proxy_latency: Arc<proxy_latency::ProxyLatency>,
    prompt_exposure: Arc<prompt_injection::Exposure>,
    request_logger: Arc<request_logger::RequestLogger>,
    agent_activity: Arc<agent_activity::AgentActivity>,
    pub metrics: Arc<metrics::Metrics>,
    #[doc(hidden)]
    pub traces: Arc<trace::TraceStore>,
    #[doc(hidden)]
    pub memory_monitor: Arc<memory_monitor::MemoryMonitor>,
    /// Runtime-scoped coordination port injected above `safeyolo-proxy-runtime`.
    /// Reloads call `after_reload` so the underlying process-owned transport,
    /// namespace, diagnostic retention, and cleanup remain stable.
    pub coord: Arc<dyn coord_support::CoordRuntimePort>,
    approval_outcomes: Arc<dyn approvals::outcome_port::ApprovalOutcomePort>,
    job_runtime: Arc<dyn jobs::JobRuntimePort>,
    via_token: String,
    pub instance_id: String,
}

impl Runtime {
    pub fn parent(&self) -> &Option<config::ParentProxy> {
        &self.parent
    }
    pub fn tls(&self) -> &Option<Arc<rustls::ClientConfig>> {
        &self.tls
    }
    pub fn tls_h2(&self) -> &Option<Arc<rustls::ClientConfig>> {
        &self.tls_h2
    }
    pub fn certificate_authority(&self) -> &Option<Arc<tls::CertificateAuthority>> {
        &self.certificate_authority
    }
    pub fn passthrough(&self) -> &Arc<RwLock<tunnels::Passthrough>> {
        &self.passthrough
    }
    pub fn scanner(&self) -> &inspection::Scanner {
        &self.scanner
    }
    pub fn operator_modes(&self) -> &Arc<OperatorModes> {
        &self.operator_modes
    }
    pub fn gateway_grant_view(&self) -> &Option<grants::PublishedGrants> {
        &self.gateway_grant_view
    }
    pub fn docker_projects(&self) -> &Arc<tokio::sync::Mutex<()>> {
        &self.docker_projects
    }
    pub fn credential_guard(&self) -> &Option<credential_guard::CredentialGuard> {
        &self.credential_guard
    }
    pub fn credential_key_empty(&self) -> bool {
        self.credential_key_empty
    }
    pub fn tasks(&self) -> &tasks::Registry {
        &self.tasks
    }
    pub fn admin_address(&self) -> Option<std::net::SocketAddr> {
        self.admin_address
    }
    pub fn admin_shield(&self) -> &admin_shield::AdminShield {
        &self.admin_shield
    }
    pub fn network_guard(&self) -> &network_guard::NetworkGuard {
        &self.network_guard
    }
    pub fn circuits(&self) -> &circuits::CircuitBreaker {
        &self.circuits
    }
    pub fn flow_recorder(&self) -> &Arc<flow_recorder::FlowRecorder> {
        &self.flow_recorder
    }
    pub fn traffic_view(&self) -> &Arc<traffic_view::TrafficView> {
        &self.traffic_view
    }
    pub fn audit(&self) -> &Arc<audit::Writer> {
        &self.audit
    }
    pub fn connection_events(&self) -> &Option<Arc<connection_events::ConnectionEvents>> {
        &self.connection_events
    }
    pub fn active_requests(&self) -> &Arc<active_requests::ActiveRequests> {
        &self.active_requests
    }
    pub fn proxy_latency(&self) -> &Arc<proxy_latency::ProxyLatency> {
        &self.proxy_latency
    }
    pub fn prompt_exposure(&self) -> &Arc<prompt_injection::Exposure> {
        &self.prompt_exposure
    }
    pub fn request_logger(&self) -> &Arc<request_logger::RequestLogger> {
        &self.request_logger
    }
    pub fn agent_activity(&self) -> &Arc<agent_activity::AgentActivity> {
        &self.agent_activity
    }
    pub fn traces(&self) -> &Arc<trace::TraceStore> {
        &self.traces
    }
    pub fn memory_monitor(&self) -> &Arc<memory_monitor::MemoryMonitor> {
        &self.memory_monitor
    }
    pub fn via_token(&self) -> &String {
        &self.via_token
    }
    pub fn http_handler(&self) -> &Arc<dyn http_support::HttpHandler> {
        &self.http
    }
    pub fn approval_outcomes(&self) -> &Arc<dyn approvals::outcome_port::ApprovalOutcomePort> {
        &self.approval_outcomes
    }
    pub fn job_runtime(&self) -> &Arc<dyn jobs::JobRuntimePort> {
        &self.job_runtime
    }

    #[doc(hidden)]
    pub fn load_gateway_vault(&self) -> Result<Option<LoadedGatewayVault>, Error> {
        self.gateway_vault.load()
    }

    #[doc(hidden)]
    pub async fn load_gateway_vault_async(&self) -> Result<Option<LoadedGatewayVault>, Error> {
        self.gateway_vault.load_async().await
    }

    /// Read the selected storage kind without exposing its backing path.
    pub fn credential_storage(
        &self,
    ) -> Result<Option<credentials::Storage>, credentials::VaultError> {
        credentials::storage(&self.gateway_vault.data_dir)
    }

    /// Read metadata through the process-owned credential loader.
    pub async fn credential_metadata(
        &self,
    ) -> Result<Vec<credentials::CredentialMetadata>, credential_injection::VaultUnavailable> {
        use credential_injection::VaultUnavailable;
        match self.gateway_vault.load_async().await {
            Ok(Some(loaded)) => loaded
                .vault
                .metadata()
                .map_err(|_| VaultUnavailable::Unavailable),
            Ok(None) => Err(self.gateway_vault.unavailable_reason()),
            Err(_) => Err(VaultUnavailable::Unavailable),
        }
    }

    /// Run on a blocking worker, as credential storage can wait on file locks.
    pub fn unlock_credentials(&self, passphrase: &credentials::Secret) -> Result<(), Error> {
        self.gateway_vault.unlock(passphrase)
    }

    /// Run on a blocking worker, as credential storage can wait on file locks.
    pub fn lock_credentials(&self) -> Result<(), Error> {
        self.gateway_vault.lock()
    }

    #[cfg(any(test, feature = "runtime-tests"))]
    #[doc(hidden)]
    pub fn new(
        config: Config,
        default_via: &str,
        previous: Option<&Runtime>,
        admin_address: Option<std::net::SocketAddr>,
    ) -> Result<Self, Error> {
        let http = test_handlers::http_handler();
        Self::new_with_http(config, default_via, previous, admin_address, http)
    }

    #[cfg(any(test, feature = "runtime-tests"))]
    pub fn new_with_http(
        config: Config,
        default_via: &str,
        previous: Option<&Runtime>,
        admin_address: Option<std::net::SocketAddr>,
        http: Arc<dyn http_support::HttpHandler>,
    ) -> Result<Self, Error> {
        let http = previous.map_or(http, |runtime| runtime.http.after_reload());
        let coord = previous.map_or_else(coord_support::noop_coord, |runtime| {
            runtime.coord.after_reload(&config)
        });
        let approval_outcomes = previous
            .map_or_else(approvals::outcome_port::default_outcomes, |runtime| {
                runtime.approval_outcomes.clone()
            });
        let job_runtime =
            previous.map_or_else(jobs::default_jobs, |runtime| runtime.job_runtime.clone());
        Self::load(
            config,
            default_via,
            previous,
            http,
            coord,
            approval_outcomes,
            job_runtime,
            admin_address,
            None,
            None,
            &mut None,
        )
    }

    #[cfg(any(test, feature = "runtime-tests"))]
    pub fn new_with_coord(
        config: Config,
        default_via: &str,
        previous: Option<&Runtime>,
        admin_address: Option<std::net::SocketAddr>,
        coord: Arc<dyn coord_support::CoordRuntimePort>,
    ) -> Result<Self, Error> {
        Self::new_with_ports(
            config,
            default_via,
            previous,
            admin_address,
            coord,
            approvals::outcome_port::default_outcomes(),
            jobs::default_jobs(),
        )
    }

    #[cfg(any(test, feature = "runtime-tests"))]
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_ports(
        config: Config,
        default_via: &str,
        previous: Option<&Runtime>,
        admin_address: Option<std::net::SocketAddr>,
        coord: Arc<dyn coord_support::CoordRuntimePort>,
        approval_outcomes: Arc<dyn approvals::outcome_port::ApprovalOutcomePort>,
        job_runtime: Arc<dyn jobs::JobRuntimePort>,
    ) -> Result<Self, Error> {
        struct NoopHttp;
        impl http_support::HttpHandler for NoopHttp {
            fn after_reload(&self) -> Arc<dyn http_support::HttpHandler> {
                Arc::new(NoopHttp)
            }
            fn clear(&self) {}
            fn shutdown(&self) -> http_support::ShutdownFuture<'_> {
                Box::pin(async {})
            }
            fn serve_request(
                &self,
                _runtime: Arc<Runtime>,
                _state: RuntimeState,
                _identity: ConnectionIdentity,
                _request: hyper::Request<hyper::body::Incoming>,
                _upgrades: UpgradeTasks,
            ) -> http_support::RequestFuture {
                Box::pin(async { unreachable!("noop HTTP handler in non-HTTP test") })
            }
        }
        let http: Arc<dyn http_support::HttpHandler> = previous.map_or_else(
            || Arc::new(NoopHttp) as _,
            |runtime| runtime.http.after_reload(),
        );
        let coord = previous.map_or(coord, |runtime| runtime.coord.after_reload(&config));
        let approval_outcomes = previous.map_or(approval_outcomes, |runtime| {
            runtime.approval_outcomes.clone()
        });
        let job_runtime = previous.map_or(job_runtime, |runtime| runtime.job_runtime.clone());
        Self::load(
            config,
            default_via,
            previous,
            http,
            coord,
            approval_outcomes,
            job_runtime,
            admin_address,
            None,
            None,
            &mut None,
        )
    }

    #[expect(
        clippy::result_unit_err,
        reason = "Keep the existing public activation API's success-or-failure result."
    )]
    pub fn activate_credential_snapshot(
        &self,
        phase: credentials::ActivationPhase,
        metadata: &[credentials::CredentialMetadata],
    ) -> std::result::Result<(), ()> {
        self.credential_activation.activate(phase, metadata)
    }

    /// Select credentials for one injection without exposing the process vault.
    pub async fn prepare_gateway_injection(
        &self,
        credential: services::CredentialSelection,
        request: credential_injection::RequestInfo<'_>,
    ) -> Result<
        (
            std::result::Result<credential_injection::Start, credential_injection::Error>,
            Option<oauth::OAuthRefresh>,
        ),
        Error,
    > {
        let loaded = if credential.auth_kind.is_some() {
            self.gateway_vault.load_for_injection().await?
        } else {
            Err(credential_injection::VaultUnavailable::Unavailable)
        };
        let vault = loaded
            .as_ref()
            .map(|loaded| &loaded.vault)
            .map_err(|reason| *reason);
        if let Ok(vault) = vault {
            let _ = vault.reload_if_changed();
        }
        let start = credential_injection::prepare(
            credential,
            vault,
            request,
            time::OffsetDateTime::now_utc(),
        );
        Ok((start, loaded.ok().map(|loaded| loaded.oauth)))
    }

    /// Bind one request's guard without exposing the loaded credential store.
    pub async fn credential_guard_for_codex(
        &self,
    ) -> Result<Option<credential_guard::CredentialGuard>, Error> {
        let vault = self
            .gateway_vault
            .load_async()
            .await?
            .map(|loaded| loaded.vault);
        Ok(self
            .credential_guard
            .as_ref()
            .map(|guard| guard.clone().with_codex_vault(vault)))
    }

    #[cfg(any(test, feature = "runtime-tests"))]
    pub fn install_grants_for_test(&mut self, store: grants::Store) -> Result<(), Error> {
        self.gateway_grant_view = Some(store.view()?);
        self.gateway_grants = Some(store);
        Ok(())
    }

    #[cfg(any(test, feature = "runtime-tests"))]
    pub fn replace_traces_for_test(&mut self, traces: trace::TraceStore) {
        self.traces = Arc::new(traces);
    }

    #[cfg(any(test, feature = "runtime-tests"))]
    pub fn replace_audit_for_test(&mut self, audit: audit::Writer) {
        self.audit = Arc::new(audit);
    }

    #[cfg(any(test, feature = "runtime-tests"))]
    pub fn with_policy_for_test(&self, policy: policy::Policy) -> Result<Self, Error> {
        prepare_policy_runtime(self, policy)
    }

    #[cfg(any(test, feature = "runtime-tests"))]
    pub fn policy_source_for_test(&self) -> Option<&str> {
        self.policy.as_ref()?.native_source_text()
    }

    #[allow(clippy::too_many_arguments)]
    fn load(
        mut config: Config,
        default_via: &str,
        previous: Option<&Runtime>,
        http: Arc<dyn http_support::HttpHandler>,
        coord: Arc<dyn coord_support::CoordRuntimePort>,
        approval_outcomes: Arc<dyn approvals::outcome_port::ApprovalOutcomePort>,
        job_runtime: Arc<dyn jobs::JobRuntimePort>,
        admin_address: Option<std::net::SocketAddr>,
        event_address: Option<std::net::SocketAddr>,
        capture_address: Option<admin_shield::BoundTcpEndpoint>,
        service_files: &mut Option<services::CatalogMetadata>,
    ) -> Result<Self, Error> {
        let mut startup = previous
            .is_none()
            .then(|| startup_timings::StartupTimings::new("runtime"));
        config.validate()?;
        let mut admin_shield = admin_shield::AdminShield::new(
            config.admin_port.unwrap_or(9090),
            &config.admin_shield_extra_ports,
        )?;
        if let Some(previous) = previous {
            admin_shield.retain_ingress_endpoints(&previous.admin_shield);
        }
        if let Some(bound) = admin_address {
            admin_shield.protect_bound_port(bound);
        }
        if let Some(bound) = event_address {
            admin_shield.protect_bound_port(bound);
        }
        let capture_address = previous.map_or(capture_address, |runtime| {
            runtime
                .connection_events
                .as_ref()
                .and_then(|events| events.observations.capture.get())
                .and_then(|capture| capture.tcp_endpoint)
        });
        if let Some(bound) = capture_address {
            admin_shield.protect_capture_endpoint(bound);
        }
        let tasks = if let Some(runtime) = previous {
            runtime.tasks.clone()
        } else if config.native_product {
            tasks::Registry::open(&config.data_dir().join("tasks.json"))?
        } else {
            tasks::Registry::default()
        };
        let service_mutations = previous
            .map(|runtime| runtime.service_mutations.clone())
            .unwrap_or_default();
        let audit = match previous {
            Some(runtime) => runtime.audit.clone(),
            None => Arc::new(
                audit::Writer::new(
                    config.audit_log_path.clone().unwrap_or_else(|| {
                        std::env::var_os("SAFEYOLO_LOG_PATH")
                            .map(PathBuf::from)
                            .unwrap_or_else(|| PathBuf::from("/app/logs/safeyolo.jsonl"))
                    }),
                    match &config.native_settings {
                        Some(settings) => settings.audit.writer_settings(),
                        None => audit::Settings::from_env()?,
                    },
                )
                .with_instance_directory(config.native_config_dir.clone())
                .with_named_controls(config.native_product)
                .with_approvals(config.data_dir().join("approvals.sqlite3")),
            ),
        };
        let result = (|| {
            let registry = load_service_catalog(&config, &audit, service_files)?;
            let mut policy = config
                .policy_file
                .as_ref()
                .map(|path| {
                    let load = if config.native_product {
                        policy_runtime::load_native
                    } else {
                        policy_runtime::load
                    };
                    load(
                        path,
                        registry,
                        previous.and_then(|runtime| runtime.policy.as_deref()),
                        &audit,
                    )
                })
                .transpose()?;
            if let Some(policy) = policy.as_mut() {
                policy.set_identity_root(
                    config
                        .native_config_dir
                        .clone()
                        .unwrap_or_else(host_platform::config_dir),
                );
            }
            if let Some(controls) = policy.as_ref().and_then(policy::Policy::native_controls) {
                controls.configure(&mut config);
            }
            // The registry is process-owned across Runtime reloads. Reapply
            // its selected task only after the new baseline has compiled;
            // failure rejects the candidate and retains the prior snapshot.
            if let Some(policy) = policy.as_mut()
                && let Some((task_id, task)) =
                    tasks.active().map_err(|error| Box::new(error) as Error)?
            {
                let mut candidate = policy
                    .with_task_document(task.document())
                    .map_err(|error| Box::new(error) as Error)?;
                candidate.bind_registered_task(&task_id);
                *policy = candidate;
            }
            if let Some(timing) = startup.as_mut() {
                timing.record("policy");
            }
            let mut credential_startup = previous
                .is_none()
                .then(|| startup_timings::StartupTimings::new("credential_preparation"));
            let credential_activation = previous
                .map(|runtime| runtime.credential_activation.clone())
                .unwrap_or_default();
            let data_dir = config.data_dir();
            let gateway_vault = previous
                .filter(|runtime| runtime.gateway_vault.data_dir == data_dir)
                .map(|runtime| runtime.gateway_vault.clone())
                .unwrap_or_else(|| GatewayVault {
                    data_dir,
                    loaded: Arc::new(Mutex::new(None)),
                    activation: credential_activation.clone(),
                });
            let operator_modes = previous
                .filter(|_| !config.native_product)
                .map(|runtime| runtime.operator_modes.clone())
                .unwrap_or_else(|| Arc::new(OperatorModes::from_config(&config)));
            let gateway_grants = if let Some(previous_store) = previous
                .filter(|runtime| runtime.config.policy_file == config.policy_file)
                .and_then(|runtime| runtime.gateway_grants.as_ref())
            {
                Some(previous_store.clone())
            } else if let Some(path) = config
                .policy_file
                .as_ref()
                .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("toml"))
                && config.gateway_builtin_services_dir.is_some()
            {
                Some(grants::Store::open(path, time::OffsetDateTime::now_utc())?)
            } else {
                None
            };
            // Initial startup has no live admin writer. Store::open may
            // normalize legacy grant metadata, so observe its durable result.
            // During a live config reload, keep the candidate's earlier
            // watermark so an authorization committed after compilation is
            // picked up by the policy watcher.
            if let Some(policy) = policy.as_mut()
                && gateway_grants.is_some()
                && previous.is_none()
            {
                policy.observe_baseline_files(
                    previous.and_then(|runtime| runtime.policy.as_deref()),
                )?;
            }
            let gateway_grant_view = if previous.is_none() {
                gateway_grants
                    .as_ref()
                    .map(grants::Store::view)
                    .transpose()?
            } else {
                previous.and_then(|runtime| runtime.gateway_grant_view.clone())
            };
            if let Some(timing) = credential_startup.as_mut() {
                timing.record("grants");
            }
            // CredentialGuard is a native generation owned by the same Runtime
            // publication as the accepted Policy. Reuse the key on ordinary
            // reloads; an empty environment key deliberately retries loading
            // the configured source, matching the source lifecycle contract.
            let (credential_guard, credential_key_empty) = if let Some(policy) = policy.as_ref() {
                let previous_guard = previous.and_then(|runtime| runtime.credential_guard.as_ref());
                let key = if previous_guard.is_none()
                    || previous.is_some_and(|runtime| runtime.credential_key_empty)
                {
                    let environment = std::env::var_os("CREDGUARD_HMAC_SECRET").map(|value| {
                        zeroize::Zeroizing::new(std::os::unix::ffi::OsStringExt::into_vec(value))
                    });
                    Some(credential_hmac::load(
                        &config.data_dir().join("hmac_secret"),
                        environment
                            .as_ref()
                            .map(|value| std::os::unix::ffi::OsStrExt::from_bytes(value)),
                    )?)
                } else {
                    None
                };
                if let Some(timing) = credential_startup.as_mut() {
                    timing.record("hmac_key");
                }
                let seed = previous_guard
                    .cloned()
                    .unwrap_or_else(|| credential_guard::CredentialGuard::new(&[]));
                let (guard, _) = seed.prepare_policy_with_key(
                    policy,
                    key.as_ref().map(credential_hmac::HmacSecret::as_bytes),
                )?;
                (
                    Some(guard),
                    key.as_ref()
                        .is_some_and(credential_hmac::HmacSecret::is_empty),
                )
            } else {
                (
                    previous.and_then(|runtime| runtime.credential_guard.clone()),
                    previous.is_none_or(|runtime| runtime.credential_key_empty),
                )
            };
            if let Some(timing) = credential_startup.as_mut() {
                timing.record("guard");
            }
            if let Some(timing) = startup.as_mut() {
                timing.record("credentials");
            }
            let network_guard = previous
                .map(|runtime| runtime.network_guard.clone())
                .unwrap_or_default();
            let circuits = previous
                .map(|runtime| runtime.circuits.clone())
                .unwrap_or_default();
            let test_context = previous
                .map(|runtime| runtime.test_context.clone())
                .unwrap_or_default();
            let request_logger = previous
                .map(|runtime| runtime.request_logger.clone())
                .unwrap_or_default();
            let agent_activity = previous
                .map(|runtime| runtime.agent_activity.clone())
                .unwrap_or_default();
            let metrics = previous
                .map(|runtime| runtime.metrics.clone())
                .unwrap_or_else(|| Arc::new(metrics::Metrics::new(circuit_runtime::now)));
            let traces = previous
                .map(|runtime| runtime.traces.clone())
                .unwrap_or_else(|| {
                    Arc::new(trace::TraceStore::new(
                        config
                            .native_settings
                            .as_ref()
                            .map(|settings| settings.trace.store_settings())
                            .unwrap_or_else(trace::Settings::from_env),
                    ))
                });
            let memory_monitor = previous
                .map(|runtime| runtime.memory_monitor.clone())
                .unwrap_or_else(|| Arc::new(memory_monitor::MemoryMonitor::new()));
            let flow_recorder = match previous {
                Some(runtime) => runtime.flow_recorder.clone(),
                None => Arc::new(flow_recorder::FlowRecorder::start(
                    config.flow_store_enabled,
                    &config.flow_store_db_path,
                    policy.as_ref(),
                    config
                        .native_settings
                        .as_ref()
                        .map(|settings| &settings.capture),
                )),
            };
            let traffic_view = previous
                .map(|runtime| runtime.traffic_view.clone())
                .unwrap_or_else(|| {
                    Arc::new(traffic_view::TrafficView::new(
                        config.flow_pruner_max,
                        config.flow_pruner_max_body_bytes,
                    ))
                });
            if let Some(timing) = startup.as_mut() {
                timing.record("flow_store");
            }
            let scanner = inspection::Scanner::default();
            if config.native_product {
                if let Some(policy) = &policy {
                    scanner.load_policy_config(
                        &policy
                            .sensor_config()
                            .map_err(|_| "inspection policy contains non-JSON values")?,
                    )?;
                }
            } else if let Some(inspection) = &config.inspection {
                let source = std::fs::read_to_string(&inspection.policy_file)?;
                let format = match inspection
                    .policy_file
                    .extension()
                    .and_then(|value| value.to_str())
                {
                    Some("toml") => policy::Format::Toml,
                    Some("yaml" | "yml") => policy::Format::Yaml,
                    _ => policy::Format::Json,
                };
                let document = policy::parse_document(&source, format)?;
                scanner.load_policy_config(&Value::Object(document))?;
            }
            if let Some(timing) = startup.as_mut() {
                timing.record("inspection");
            }
            let passthrough = Arc::new(RwLock::new(tunnels::Passthrough::new(
                &config.ignore_hosts,
                &std::env::var("SAFEYOLO_IGNORE_CIDRS").unwrap_or_default(),
            )?));
            let parent = config.parent()?;
            let certificate_authority = config
                .tls_ca_file
                .as_deref()
                .map(tls::CertificateAuthority::load)
                .transpose()?
                .map(Arc::new);
            let tls = if parent.as_ref().is_some_and(|parent| parent.tls)
                || certificate_authority.is_some()
                || config.upstream_ca_file.is_some()
            {
                Some(tls_client::parent_tls(&config)?)
            } else {
                None
            };
            let tls_h2 = tls.as_ref().map(|base| {
                let mut h2 = (**base).clone();
                h2.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
                Arc::new(h2)
            });
            if previous.is_none()
                && let Some(path) = circuit_runtime::state_path(&config)
            {
                match circuits.load_file(path, circuit_runtime::now(), &mut rand::random::<f64>) {
                    Ok(outcome) => {
                        for transition in outcome.events {
                            audit.emit(transition.audit_event(None, None))?;
                        }
                    }
                    Err(_) => eprintln!("Circuit state load failed"),
                }
            }
            if let Some(timing) = startup.as_mut() {
                timing.record("tls_and_circuits");
            }
            let runtime = Self {
                parent,
                tls,
                tls_h2,
                http,
                certificate_authority,
                passthrough,
                scanner,
                policy: policy.map(Arc::new),
                gateway_vault,
                credential_activation,
                operator_modes,
                gateway_grants,
                gateway_grant_view,
                check_tasks: previous
                    .map(|runtime| runtime.check_tasks.clone())
                    .unwrap_or_default(),
                docker_projects: previous
                    .map(|runtime| runtime.docker_projects.clone())
                    .unwrap_or_default(),
                credential_guard,
                credential_key_empty,
                tasks,
                service_mutations,
                service_reload: previous
                    .map(|runtime| runtime.service_reload.clone())
                    .unwrap_or_default(),
                admin_address,
                operator_event_address: event_address
                    .or_else(|| previous.and_then(|runtime| runtime.operator_event_address)),
                operator_feed_health: previous
                    .map(|runtime| runtime.operator_feed_health.clone())
                    .unwrap_or_default(),
                configuration_revision: uuid::Uuid::new_v4(),
                admin_shield,
                network_guard,
                circuits,
                test_context,
                flow_recorder,
                traffic_view,
                audit: audit.clone(),
                connection_events: match previous {
                    Some(previous) => previous.connection_events.clone(),
                    None => connection_events::ConnectionEvents::new(
                        &config,
                        default_via,
                        audit.clone(),
                        &metrics,
                    ),
                },
                active_requests: previous.map_or_else(
                    || Arc::new(active_requests::ActiveRequests::default()),
                    |previous| previous.active_requests.clone(),
                ),
                proxy_latency: {
                    let latency = previous.map_or_else(
                        || Arc::new(proxy_latency::ProxyLatency::default()),
                        |previous| previous.proxy_latency.clone(),
                    );
                    let _ = metrics.proxy_latency.set(latency.clone());
                    latency
                },
                prompt_exposure: previous.map_or_else(
                    || Arc::new(prompt_injection::Exposure::default()),
                    |previous| previous.prompt_exposure.clone(),
                ),
                request_logger,
                agent_activity,
                metrics,
                traces,
                memory_monitor,
                coord,
                approval_outcomes,
                job_runtime,
                via_token: config
                    .via_token
                    .clone()
                    .unwrap_or_else(|| default_via.to_owned()),
                config,
                instance_id: default_via.to_owned(),
            };
            if previous.is_none() {
                runtime.configure_declarations()?;
                runtime.record_service_reload(None);
            }
            if let Some(timing) = startup.as_mut() {
                timing.record("declarations");
            }

            Ok(runtime)
        })();
        // Catalog errors can start the writer before a Runtime exists. Drain
        // that startup owner's diagnostics; a rejected reload keeps its writer.
        if previous.is_none()
            && result.is_err()
            && !matches!(audit.shutdown(Duration::from_secs(5)), Ok(true))
        {
            let _ = writeln!(
                std::io::stderr().lock(),
                "Startup audit writer shutdown did not complete"
            );
        }
        result
    }

    fn record_service_reload(&self, error: Option<&Error>) {
        // A poisoned diagnostic lock must not veto an otherwise valid reload.
        // The operator readback reports unavailable evidence in that case.
        if let Ok(mut reload) = self.service_reload.write() {
            if self.config.gateway_builtin_services_dir.is_some()
                && self.config.gateway_services_dir.is_some()
            {
                reload.record(error);
            } else {
                *reload = services::CatalogReload::default();
            }
        }
    }

    fn withhold_revoked_approval_results(&self, previous: &Runtime) -> Result<(), Error> {
        if let Some(previous_policy) = previous.policy.as_deref() {
            for (name, id) in previous_policy.agent_identities() {
                if self
                    .policy
                    .as_deref()
                    .and_then(|policy| policy.evidence_agent_id(name))
                    != Some(id)
                {
                    self.audit.approvals().withhold_results(id)?;
                    self.approval_outcomes
                        .revoke_collaboration_identity(&self.config.data_dir(), id)?;
                }
            }
        }
        Ok(())
    }

    fn configure_declarations(&self) -> Result<(), Error> {
        let options = test_context::Options {
            block: self.config.test_context_block,
            inject_declared: self.config.test_context_inject_declared,
            declared_ttl: self.config.test_context_declared_ttl.clone(),
        };
        match &self.policy {
            Some(policy) => {
                policy.configure_test_context_declarations(&self.test_context, options)?
            }
            None => self.test_context.configure_declarations(None, options)?,
        }
        Ok(())
    }
}

/// Prepare one policy generation without changing the active request view.
fn prepare_policy_runtime(previous: &Runtime, policy: policy::Policy) -> Result<Runtime, Error> {
    let previous_guard = previous
        .credential_guard
        .as_ref()
        .ok_or("credential guard is unavailable")?;
    let (credential_guard, _) = previous_guard.prepare_policy(&policy)?;
    let gateway_grants = previous.gateway_grants.clone();
    let gateway_grant_view = previous.gateway_grant_view.clone();
    let mut config = previous.config.clone();
    let mut scanner = previous.scanner.clone();
    let mut operator_modes = previous.operator_modes.clone();
    if let Some(controls) = policy.native_controls() {
        controls.configure(&mut config);
        operator_modes = Arc::new(OperatorModes::from_config(&config));
        scanner = inspection::Scanner::default();
        scanner.load_policy_config(
            &policy
                .sensor_config()
                .map_err(|_| "inspection policy contains non-JSON values")?,
        )?;
    }
    Ok(Runtime {
        policy: Some(Arc::new(policy)),
        credential_guard: Some(credential_guard),
        gateway_grants,
        gateway_grant_view,
        config,
        operator_modes,
        scanner,
        http: previous.http.after_reload(),
        ..previous.clone()
    })
}

/// Reuse the durable transaction and its rollback callback. The file lock is
/// acquired before the runtime lock, as in expiry and service mutations.
pub fn apply_native_policy(
    state: &RuntimeState,
    source: &str,
    expected_source: Option<&str>,
    expected_feed: Option<(&str, &str)>,
) -> Result<Value, Error> {
    edit_native_policy(state, false, |saved| {
        if expected_source.is_some_and(|expected| expected != saved) {
            return Err(approvals::ApprovalError {
                kind: approvals::ErrorKind::Invalid,
                message: "Saved policy changed during review. Run policy setup again to review the current policy.".into(),
            });
        }
        let current = state.read().map_err(|_| approvals::ApprovalError {
            kind: approvals::ErrorKind::Activation,
            message: "runtime unavailable".into(),
        })?;
        let path = current
            .config
            .policy_file
            .as_ref()
            .ok_or_else(|| approvals::ApprovalError {
                kind: approvals::ErrorKind::Activation,
                message: "policy unavailable".into(),
            })?;
        if let Some((name, digest)) = expected_feed {
            let current_digest = policy_feeds::first_use_configuration_digest(
                path.parent().unwrap_or(Path::new(".")),
                name,
            )
            .map_err(|error| approvals::invalid(error.to_string()))?;
            if current_digest != digest {
                return Err(approvals::invalid(cli_spec::template(
                    "policy_setup",
                    "source_changed",
                    &[],
                )));
            }
        }
        current
            .policy
            .as_ref()
            .ok_or_else(|| approvals::ApprovalError {
                kind: approvals::ErrorKind::Activation,
                message: "active policy unavailable".into(),
            })?
            .reload_native_source(source, path)
            .map_err(|error| approvals::ApprovalError {
                kind: approvals::ErrorKind::Invalid,
                message: error.to_string(),
            })?;
        Ok(((), source.to_owned()))
    })?;
    let current = state.read().map_err(|_| "runtime lock is unavailable")?;
    let path = current
        .config
        .policy_file
        .as_ref()
        .ok_or("policy path is unavailable")?;
    let mut result = current
        .policy
        .as_ref()
        .and_then(|policy| policy.native_view(path))
        .ok_or("active policy is unavailable")?;
    result["status"] = json!("active");
    Ok(result)
}

/// An approval edits the latest locked source through the same activation and
/// rollback transaction as policy apply. Gateway/store, file and runtime locks
/// retain their existing order. A repeated decision does not publish a policy.
pub fn edit_native_policy<T>(
    state: &RuntimeState,
    skip_unchanged: bool,
    prepare: impl FnOnce(&str) -> std::result::Result<(T, String), approvals::ApprovalError>,
) -> Result<T, Error> {
    let path = state
        .read()
        .map_err(|_| "runtime lock is unavailable")?
        .config
        .policy_file
        .clone()
        .ok_or("policy path is unavailable")?;
    let mut activate = native_policy_activation(state, path.clone());
    let store = state
        .read()
        .map_err(|_| "runtime lock is unavailable")?
        .gateway_grants
        .clone();
    if let Some(store) = store {
        Ok(store.edit_native_policy(skip_unchanged, |source, _| prepare(source), activate)?)
    } else {
        Ok(approvals::policy_transaction(
            &path,
            skip_unchanged,
            prepare,
            |source, activation| activate(source, activation, None),
        )?)
    }
}

/// Review admission holds the latest store, source and runtime together, from
/// comparison through save, activation, receipt and rollback. Candidate loading
/// belongs to `prepare`; activation publishes that same compiled policy.
#[doc(hidden)]
pub fn adopt_native_policy(
    state: &RuntimeState,
    prepare: impl FnOnce(
        &str,
        &Runtime,
        &[grants::Grant],
    ) -> approvals::Result<(String, policy::Policy)>,
    committed: impl FnOnce() -> approvals::Result<()>,
) -> approvals::Result<()> {
    use std::cell::RefCell;
    let (path, store) = {
        let current = state
            .read()
            .map_err(|_| approvals::invalid("runtime unavailable"))?;
        (
            current
                .config
                .policy_file
                .clone()
                .ok_or_else(|| approvals::invalid("policy unavailable"))?,
            current.gateway_grants.clone(),
        )
    };
    let locked = RefCell::new(None);
    let candidate = RefCell::new(None);
    let previous = RefCell::new(None);
    let mut committed = Some(committed);
    let prepare = |source: &str, grants: &[grants::Grant]| {
        let current = state
            .write()
            .map_err(|_| approvals::invalid("runtime unavailable"))?;
        let (source, policy) = prepare(source, &current, grants)?;
        let runtime = prepare_policy_runtime(&current, policy)
            .map_err(|_| approvals::invalid("candidate runtime could not be prepared"))?;
        *previous.borrow_mut() = Some(Arc::clone(&current));
        *candidate.borrow_mut() = Some(runtime);
        *locked.borrow_mut() = Some(current);
        Ok(((), source))
    };
    let mut activate =
        |_: &str, activation, grant_view: Option<grants::PublishedGrants>| -> Result<(), String> {
            let mut locked = locked.borrow_mut();
            let current = locked.as_mut().ok_or("runtime lock unavailable")?;
            let candidate_activation = matches!(activation, approvals::PolicyActivation::Candidate);
            let mut runtime = match activation {
                approvals::PolicyActivation::Candidate => candidate
                    .borrow_mut()
                    .take()
                    .ok_or("candidate unavailable")?,
                approvals::PolicyActivation::Rollback { lists } => {
                    let mut runtime = previous
                        .borrow_mut()
                        .take()
                        .ok_or("previous runtime unavailable")?
                        .as_ref()
                        .clone();
                    if let Some(policy) = runtime.policy.as_mut() {
                        Arc::make_mut(policy)
                            .observe_restored_native_file(lists)
                            .map_err(|error| error.to_string())?;
                    }
                    runtime
                }
            };
            if candidate_activation && let Some(policy) = runtime.policy.as_mut() {
                Arc::make_mut(policy)
                    .observe_baseline_files(current.policy.as_deref())
                    .map_err(|error| error.to_string())?;
            }
            if candidate_activation && grant_view.is_some() {
                runtime.gateway_grant_view = grant_view;
            }
            runtime
                .configure_declarations()
                .map_err(|error| error.to_string())?;
            runtime
                .withhold_revoked_approval_results(current)
                .map_err(|error| error.to_string())?;
            **current = Arc::new(runtime);
            if candidate_activation {
                committed.take().ok_or("receipt callback unavailable")?()
                    .map_err(|error| error.to_string())?;
            }
            Ok(())
        };
    if let Some(store) = store {
        store.edit_native_policy(false, prepare, activate)
    } else {
        approvals::policy_transaction(
            &path,
            false,
            |source| prepare(source, &[]),
            |source, activation| activate(source, activation, None),
        )
    }
}

/// Document edits use the policy apply transaction, preserving grants,
/// current counters, and exact rollback.
pub fn edit_native_policy_document<T>(
    state: &RuntimeState,
    edit: impl FnOnce(&mut toml_edit::DocumentMut) -> Result<T, approvals::ApprovalError>,
) -> Result<T, Error> {
    edit_native_policy(state, false, |source| {
        let (mut document, context) =
            policy::parse_toml_for_edit(source).map_err(|error| approvals::ApprovalError {
                kind: approvals::ErrorKind::Invalid,
                message: error.to_string(),
            })?;
        let result = edit(&mut document)?;
        Ok((
            result,
            policy::restore_large_toml_integers(&document.to_string(), &context),
        ))
    })
}

pub fn native_policy_activation(
    state: &RuntimeState,
    path: PathBuf,
) -> impl FnMut(&str, approvals::PolicyActivation, Option<grants::PublishedGrants>) -> Result<(), String>
+ '_ {
    let mut locked_runtime = None;
    let mut before_activation = None;
    move |saved: &str, activation, grant_view| {
        // Acquire after the store/file locks, and retain through rollback.
        // No runtime writer can interleave with the rejected transaction.
        if locked_runtime.is_none() {
            locked_runtime = Some(
                state
                    .write()
                    .map_err(|_| "runtime lock is unavailable".to_string())?,
            );
        }
        let current = locked_runtime
            .as_mut()
            .ok_or("runtime lock is unavailable")?;
        if current.config.policy_file.as_ref() != Some(&path) {
            return Err("policy source changed before activation; read the current policy".into());
        }
        let candidate_activation = matches!(activation, approvals::PolicyActivation::Candidate);
        let mut runtime = match activation {
            approvals::PolicyActivation::Candidate => {
                before_activation = Some(Arc::clone(current));
                let policy = current
                    .policy
                    .as_ref()
                    .ok_or("active policy is unavailable")?;
                let mut candidate = policy
                    .reload_native_source(saved, &path)
                    .map_err(|error| error.to_string())?;
                candidate
                    .observe_baseline_files(Some(policy))
                    .map_err(|error| error.to_string())?;
                prepare_policy_runtime(current, candidate).map_err(|error| error.to_string())?
            }
            approvals::PolicyActivation::Rollback { lists } => {
                // Restored SAVED bytes may never have been live. Restore
                // the exact pre-apply generation instead of compiling them.
                let previous = before_activation
                    .take()
                    .unwrap_or_else(|| Arc::clone(current));
                let mut runtime = previous.as_ref().clone();
                if let Some(policy) = runtime.policy.as_mut() {
                    Arc::make_mut(policy)
                        .observe_restored_native_file(lists)
                        .map_err(|error| error.to_string())?;
                }
                runtime
            }
        };
        if candidate_activation && grant_view.is_some() {
            runtime.gateway_grant_view = grant_view;
        }
        runtime
            .configure_declarations()
            .map_err(|error| error.to_string())?;
        runtime
            .withhold_revoked_approval_results(current)
            .map_err(|error| error.to_string())?;
        **current = Arc::new(runtime);
        Ok(())
    }
}

/// A baseline or catalog change uses the same preparation and publication
/// boundary as an Admin API apply, under the latest generation and counters.
#[doc(hidden)]
pub fn reload_native_policy(
    state: &RuntimeState,
    registry: Option<Arc<services::Registry>>,
) -> Result<bool, Error> {
    let path = state
        .read()
        .map_err(|_| "runtime lock is unavailable")?
        .config
        .policy_file
        .clone()
        .ok_or("policy path is unavailable")?;
    let store = state
        .read()
        .map_err(|_| "runtime lock is unavailable")?
        .gateway_grants
        .clone();
    // Capture before the store reads source. A later saved edit must remain
    // visible even when this reload compiles already captured bytes.
    let previous_policy = state
        .read()
        .map_err(|_| "runtime lock is unavailable")?
        .policy
        .clone();
    let observed =
        policy::Policy::capture_native_baseline_files(&path, previous_policy.as_deref())?;
    let mut locked_runtime = None;
    let mut before_activation = None;
    let mut activate = |source: &str,
                        activation,
                        grant_view: Option<grants::PublishedGrants>|
     -> Result<bool, Error> {
        if locked_runtime.is_none() {
            locked_runtime = Some(state.write().map_err(|_| "runtime lock is unavailable")?);
        }
        let current = locked_runtime
            .as_mut()
            .ok_or("runtime lock is unavailable")?;
        let runtime = match activation {
            approvals::PolicyActivation::Candidate => {
                let Some(previous) = current.policy.as_ref() else {
                    return Ok(false);
                };
                if registry.is_none() && !previous.baseline_files_changed()? {
                    return Ok(false);
                }
                before_activation = Some(Arc::clone(current));
                let candidate = policy_runtime::load_native_source_locked(
                    &path,
                    source,
                    registry
                        .clone()
                        .or_else(|| previous.gateway().and_then(|gateway| gateway.registry())),
                    Some(previous),
                    &current.audit,
                    observed.clone(),
                )?;
                let mut runtime = prepare_policy_runtime(current, candidate)?;
                if grant_view.is_some() {
                    runtime.gateway_grant_view = grant_view;
                }
                if registry.is_some() {
                    runtime.record_service_reload(None);
                }
                runtime
            }
            approvals::PolicyActivation::Rollback { lists } => {
                let previous = before_activation
                    .take()
                    .unwrap_or_else(|| Arc::clone(current));
                let mut runtime = previous.as_ref().clone();
                if let Some(policy) = runtime.policy.as_mut() {
                    Arc::make_mut(policy).observe_restored_native_file(lists)?;
                }
                runtime
            }
        };
        runtime.configure_declarations()?;
        runtime.withhold_revoked_approval_results(current)?;
        **current = Arc::new(runtime);
        Ok(true)
    };
    if let Some(store) = store {
        let mut changed = false;
        store.reload_native_policy(
            time::OffsetDateTime::now_utc(),
            |source, activation, view| {
                changed = activate(source, activation, view).map_err(|error| error.to_string())?;
                Ok(changed)
            },
        )?;
        Ok(changed)
    } else {
        let _lock = approvals::lock_policy(&path)?;
        let source = zeroize::Zeroizing::new(std::fs::read_to_string(&path)?);
        activate(&source, approvals::PolicyActivation::Candidate, None)
    }
}

pub fn native_policy_status(state: &RuntimeState) -> Result<Value, Error> {
    let path = state
        .read()
        .map_err(|_| "runtime lock is unavailable")?
        .config
        .policy_file
        .clone()
        .ok_or("policy path is unavailable")?;
    let _lock = approvals::lock_policy(&path)?;
    let current = state.read().map_err(|_| "runtime lock is unavailable")?;
    let policy = current
        .policy
        .as_ref()
        .ok_or("active policy is unavailable")?;
    let mut result = policy
        .native_view(&path)
        .ok_or("active policy is unavailable")?;
    let list_files = policy.native_list_file_status();
    let lists_match = list_files
        .values()
        .all(|status| status["saved_matches_active"] == true)
        && policy.named_checks().feeds_current();
    let list_unreadable = list_files
        .values()
        .any(|status| status["status"] == "saved_unreadable");
    if !list_files.is_empty() {
        result["list_files"] = Value::Object(list_files);
    }
    let feed_sources = policy.named_checks().feed_status();
    if !feed_sources.is_empty() {
        result["feed_sources"] = json!(feed_sources);
    }
    match std::fs::read_to_string(&path) {
        Ok(saved) => {
            let saved = zeroize::Zeroizing::new(saved);
            let matches = policy.native_source_text() == Some(saved.as_str()) && lists_match;
            result["saved_matches_active"] = json!(matches);
            result["status"] = json!(if list_unreadable {
                "saved_unreadable"
            } else if matches {
                "active"
            } else {
                "saved_differs"
            });
            if !matches {
                result["repair"] = json!(
                    "Run policy check on the saved file and correct its referenced lists, then policy apply FILE to activate the inputs, or restore the active policy and lists."
                );
            }
        }
        Err(error) => {
            result["saved_matches_active"] = json!(false);
            result["status"] = json!("saved_unreadable");
            result["saved_error"] = json!(error.to_string());
            result["repair"] =
                json!("Restore access to the saved policy, then run policy apply FILE.");
        }
    }
    Ok(result)
}

/// Compile and publish an already registered task at the explicit activation
/// boundary. The outer RuntimeState lock makes enforcement, `/config`, hash,
/// and operator reads switch to one immutable generation together.
pub fn activate_registered_task(
    state: &RuntimeState,
    task_id: &str,
) -> Result<usize, TaskPolicyActivationError> {
    let mut current = state
        .write()
        .map_err(|_| TaskPolicyActivationError::Unavailable)?;
    let task = current
        .tasks
        .get(task_id)
        .map_err(TaskPolicyActivationError::Registry)?
        .ok_or(TaskPolicyActivationError::Registry(tasks::Error::NotFound))?;
    let policy = current
        .policy
        .as_ref()
        .ok_or(TaskPolicyActivationError::Unavailable)?;
    let mut candidate = policy
        .with_task_document(task.document())
        .map_err(|_| TaskPolicyActivationError::Invalid)?;
    candidate.bind_registered_task(task_id);
    let previous_guard = current
        .credential_guard
        .as_ref()
        .ok_or(TaskPolicyActivationError::Unavailable)?;
    let (credential_guard, _) = previous_guard
        .prepare_policy(&candidate)
        .map_err(|_| TaskPolicyActivationError::Invalid)?;
    let runtime = Arc::new(Runtime {
        policy: Some(Arc::new(candidate)),
        credential_guard: Some(credential_guard),
        http: current.http.after_reload(),
        ..current.as_ref().clone()
    });
    runtime
        .configure_declarations()
        .map_err(|_| TaskPolicyActivationError::Invalid)?;
    current
        .tasks
        .activate(task_id)
        .map_err(TaskPolicyActivationError::Registry)?;
    let permission_count = runtime
        .policy
        .as_deref()
        .and_then(policy::Policy::task_permissions_count)
        .unwrap_or(0);
    *current = runtime;
    Ok(permission_count)
}

/// Resume only an exact task selected by a trusted authority owner. Keep its
/// identity check, compilation, durable registry and runtime publication under
/// the same state lock as ordinary task activation.
pub fn resume_host_task(
    state: &RuntimeState,
    select: impl FnOnce(&Runtime) -> Result<(String, Value), Error>,
) -> Result<(), Error> {
    let mut current = state.write().map_err(|_| "runtime unavailable")?;
    let (task_id, document) = select(&current)?;
    let policy = current.policy.as_ref().ok_or("policy unavailable")?;
    let mut candidate = policy.with_task_document(&document)?;
    candidate.bind_registered_task(&task_id);
    let (credential_guard, _) = current
        .credential_guard
        .as_ref()
        .ok_or("credential guard unavailable")?
        .prepare_policy(&candidate)?;
    let runtime = Arc::new(Runtime {
        policy: Some(Arc::new(candidate)),
        credential_guard: Some(credential_guard),
        http: current.http.after_reload(),
        ..current.as_ref().clone()
    });
    runtime.configure_declarations()?;
    current.tasks.install_active(&task_id, document)?;
    *current = runtime;
    Ok(())
}

/// Clear a registered task. When that task is active, prepare the baseline
/// generation first and then publish it with the registry removal.
pub fn clear_registered_task(
    state: &RuntimeState,
    task_id: &str,
) -> Result<bool, TaskPolicyActivationError> {
    let mut current = state
        .write()
        .map_err(|_| TaskPolicyActivationError::Unavailable)?;
    let active = current
        .tasks
        .active()
        .map_err(TaskPolicyActivationError::Registry)?
        .is_some_and(|(active_id, _)| active_id == task_id);
    if !active {
        return current
            .tasks
            .clear(task_id)
            .map_err(TaskPolicyActivationError::Registry);
    }
    let policy = current
        .policy
        .as_ref()
        .ok_or(TaskPolicyActivationError::Unavailable)?;
    let candidate = policy.without_task();
    let previous_guard = current
        .credential_guard
        .as_ref()
        .ok_or(TaskPolicyActivationError::Unavailable)?;
    let (credential_guard, _) = previous_guard
        .prepare_policy(&candidate)
        .map_err(|_| TaskPolicyActivationError::Invalid)?;
    let runtime = Arc::new(Runtime {
        policy: Some(Arc::new(candidate)),
        credential_guard: Some(credential_guard),
        http: current.http.after_reload(),
        ..current.as_ref().clone()
    });
    runtime
        .configure_declarations()
        .map_err(|_| TaskPolicyActivationError::Invalid)?;
    let removed = current
        .tasks
        .clear(task_id)
        .map_err(TaskPolicyActivationError::Registry)?;
    if removed {
        *current = runtime;
    }
    Ok(removed)
}

#[derive(Clone, PartialEq, Eq)]
struct VaultIdentity {
    vault_path: PathBuf,
    key_path: PathBuf,
    key_fingerprint: [u8; 32],
}

struct VaultMaterial {
    identity: VaultIdentity,
    passphrase: credentials::Secret,
}

fn gateway_vault_material(data_dir: &Path) -> Option<VaultMaterial> {
    let vault_path = data_dir.join("credentials.enc");
    let key_path = data_dir.join("credentials.key");
    let passphrase = zeroize::Zeroizing::new(std::fs::read_to_string(&key_path).ok()?);
    if passphrase.trim().is_empty() {
        return None;
    }
    let fingerprint = digest(&SHA256, passphrase.trim().as_bytes());
    let mut key_fingerprint = [0; 32];
    key_fingerprint.copy_from_slice(fingerprint.as_ref());
    Some(VaultMaterial {
        identity: VaultIdentity {
            vault_path,
            key_path,
            key_fingerprint,
        },
        passphrase: credentials::Secret::new(passphrase.trim()),
    })
}

#[doc(hidden)]
#[derive(Clone)]
pub struct LoadedGatewayVault {
    vault: credentials::Vault,
    oauth: oauth::OAuthRefresh,
    identity: VaultIdentity,
}

impl LoadedGatewayVault {
    pub fn vault(&self) -> &credentials::Vault {
        &self.vault
    }

    pub fn same_identity(&self, other: &Self) -> bool {
        self.identity == other.identity
    }
}

#[derive(Clone)]
struct GatewayVault {
    data_dir: PathBuf,
    loaded: Arc<Mutex<Option<LoadedGatewayVault>>>,
    activation: CredentialActivation,
}

impl GatewayVault {
    /// Blocking credential boundary. Serialize the first unlock and retain the
    /// same Vault/OAuth owner across reloads. Recheck key identity on each use;
    /// a missing or invalid replacement never falls back to the prior key.
    fn load(&self) -> Result<Option<LoadedGatewayVault>, Error> {
        let mut loaded = self
            .loaded
            .lock()
            .map_err(|_| "credential storage unavailable")?;
        let Some(material) = gateway_vault_material(&self.data_dir)
            .filter(|material| material.identity.vault_path.is_file())
        else {
            *loaded = None;
            return Ok(None);
        };
        if loaded
            .as_ref()
            .is_some_and(|old| old.identity == material.identity)
        {
            return Ok(loaded.clone());
        }
        *loaded = None;
        if material.passphrase.expose_secret() == credentials::PASSPHRASE_KEY_MARKER {
            return Ok(None);
        }
        let vault = match credentials::Vault::unlock_native(
            material.identity.vault_path.clone(),
            &material.passphrase,
            false,
        ) {
            Ok(vault) => vault,
            Err(error) => {
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "Gateway vault unavailable: {error}"
                );
                return Ok(None);
            }
        };
        self.activation
            .activate(credentials::ActivationPhase::Candidate, &vault.metadata()?)
            .map_err(|_| "vault credential activation unavailable")?;
        *loaded = Some(LoadedGatewayVault {
            oauth: oauth::OAuthRefresh::new(vault.clone()),
            vault,
            identity: material.identity,
        });
        Ok(loaded.clone())
    }

    fn unlock(&self, passphrase: &credentials::Secret) -> Result<(), Error> {
        let mut loaded = self
            .loaded
            .lock()
            .map_err(|_| "credential storage unavailable")?;
        let material = gateway_vault_material(&self.data_dir)
            .filter(|material| {
                material.passphrase.expose_secret() == credentials::PASSPHRASE_KEY_MARKER
            })
            .ok_or("passphrase storage is not selected")?;
        let vault = credentials::Vault::unlock_existing(&material.identity.vault_path, passphrase)?;
        self.activation
            .activate(credentials::ActivationPhase::Candidate, &vault.metadata()?)
            .map_err(|_| "vault credential activation unavailable")?;
        // Do not replace a live OAuth refresh owner on a repeated unlock.
        if loaded
            .as_ref()
            .is_none_or(|old| old.identity != material.identity || old.vault.reload().is_err())
        {
            *loaded = Some(LoadedGatewayVault {
                oauth: oauth::OAuthRefresh::new(vault.clone()),
                vault,
                identity: material.identity,
            });
        }
        Ok(())
    }

    fn lock(&self) -> Result<(), Error> {
        if credentials::storage(&self.data_dir)? != Some(credentials::Storage::Passphrase) {
            return Err("passphrase storage is not selected".into());
        }
        *self
            .loaded
            .lock()
            .map_err(|_| "credential storage unavailable")? = None;
        Ok(())
    }

    // This is a diagnostic after an unsuccessful load, never authority to use a key.
    fn unavailable_reason(&self) -> credential_injection::VaultUnavailable {
        use credential_injection::VaultUnavailable;
        match std::fs::metadata(self.data_dir.join("credentials.enc")) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => VaultUnavailable::Absent,
            Ok(metadata) if metadata.is_file() => match credentials::storage(&self.data_dir) {
                Ok(Some(credentials::Storage::Passphrase)) => VaultUnavailable::Locked,
                _ => VaultUnavailable::Unavailable,
            },
            _ => VaultUnavailable::Unavailable,
        }
    }

    async fn load_for_injection(
        &self,
    ) -> Result<Result<LoadedGatewayVault, credential_injection::VaultUnavailable>, Error> {
        let owner = self.clone();
        tokio::task::spawn_blocking(move || {
            Ok::<_, Error>(owner.load()?.ok_or_else(|| owner.unavailable_reason()))
        })
        .await?
    }

    async fn load_async(&self) -> Result<Option<LoadedGatewayVault>, Error> {
        let owner = self.clone();
        tokio::task::spawn_blocking(move || owner.load()).await?
    }
}

fn load_service_catalog(
    config: &Config,
    writer: &audit::Writer,
    service_files: &mut Option<services::CatalogMetadata>,
) -> Result<Option<Arc<services::Registry>>, Error> {
    match (
        &config.gateway_builtin_services_dir,
        &config.gateway_services_dir,
    ) {
        (Some(builtin), Some(user)) => {
            let load = services::Registry::load_directories(builtin, user, &mut |problem| {
                record_service_problem(writer, problem);
            })?;
            *service_files = Some(load.metadata);
            Ok(Some(Arc::new(load.result?)))
        }
        _ => {
            *service_files = None;
            Ok(None)
        }
    }
}

#[doc(hidden)]
pub fn record_service_problem(writer: &audit::Writer, problem: &services::ServiceLoadProblem) {
    let filename = problem
        .path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy();
    let mut event = audit::Event::new(
        "ops.config_error",
        audit::Kind::Ops,
        audit::Severity::Medium,
        format!("Service definition {filename} failed to load"),
    );
    event.addon = Some("service-loader".into());
    event.details = json!({
        "file": filename,
        "error_type": problem.kind.error_type(),
        "error": network_guard::sanitize(&problem.message),
    })
    .into();
    if writer.emit(event).is_err() {
        let _ = writeln!(
            std::io::stderr().lock(),
            "Service config-error audit submission failed"
        );
    }
}

pub const PROBE_HOST: &str = "_safeyolo.probe.internal";

pub fn is_probe_host(host: &str) -> bool {
    host.strip_suffix('.')
        .unwrap_or(host)
        .eq_ignore_ascii_case(PROBE_HOST)
}

pub fn is_reserved(host: &str) -> bool {
    // A DNS root dot denotes the same endpoint. Classify that spelling locally
    // too, so a parent proxy never receives a reserved API request or token.
    host.strip_suffix('.')
        .unwrap_or(host)
        .eq_ignore_ascii_case("_safeyolo.proxy.internal")
        || is_probe_host(host)
}

fn clear_readiness(path: &Path, instance_id: &str) {
    let Ok(bytes) = std::fs::read(path) else {
        return;
    };
    let Ok(marker) = serde_json::from_slice::<Value>(&bytes) else {
        return;
    };
    if marker["instance_id"] == instance_id {
        let _ = std::fs::remove_file(path);
    }
}

mod socket_path {
    use super::*;

    /// Removes only this process's socket inode, including during partial startup failure.
    pub struct SocketPath {
        path: PathBuf,
        device: u64,
        inode: u64,
    }

    impl SocketPath {
        pub(super) fn is_current(&self) -> std::io::Result<bool> {
            match std::fs::symlink_metadata(&self.path) {
                Ok(metadata) => Ok(metadata.dev() == self.device && metadata.ino() == self.inode),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(error) => Err(error),
            }
        }

        pub(super) fn bind(path: &Path) -> Result<(UnixListener, Self), Error> {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            match std::fs::symlink_metadata(path) {
                Ok(metadata) if metadata.file_type().is_socket() => {
                    match std::os::unix::net::UnixStream::connect(path) {
                        Ok(_) => {
                            return Err(
                                format!("listener already active: {}", path.display()).into()
                            );
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                            let current = std::fs::symlink_metadata(path)?;
                            if current.dev() != metadata.dev() || current.ino() != metadata.ino() {
                                return Err("socket changed during stale listener cleanup".into());
                            }
                            std::fs::remove_file(path)?;
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
                Ok(_) => {
                    return Err(format!("socket path is not a socket: {}", path.display()).into());
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            let listener = UnixListener::bind(path)?;
            let metadata = std::fs::symlink_metadata(path)?;
            let owned = Self {
                path: path.to_owned(),
                device: metadata.dev(),
                inode: metadata.ino(),
            };
            Ok((listener, owned))
        }

        #[cfg(any(test, feature = "runtime-tests"))]
        #[doc(hidden)]
        pub fn bind_for_test(path: &Path) -> Result<(UnixListener, Self), Error> {
            Self::bind(path)
        }
    }

    impl Drop for SocketPath {
        fn drop(&mut self) {
            if let Ok(metadata) = std::fs::symlink_metadata(&self.path)
                && metadata.dev() == self.device
                && metadata.ino() == self.inode
            {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

use socket_path::SocketPath;

#[doc(hidden)]
pub struct RunningListener {
    listener: Arc<UnixListener>,
    agent_id: String,
    source_id: Option<String>,
    stop: Arc<watch::Sender<bool>>,
    task: JoinHandle<()>,
    socket: SocketPath,
}

impl RunningListener {
    fn start(
        listener: impl Into<Arc<UnixListener>>,
        socket: SocketPath,
        target: AgentListener,
        runtime: Arc<RwLock<Arc<Runtime>>>,
        ingress_peers: Arc<external_ingress::Peers>,
    ) -> Self {
        Self::start_with_job(listener, socket, target, runtime, ingress_peers, None)
    }

    #[cfg(any(test, feature = "runtime-tests"))]
    #[doc(hidden)]
    pub fn start_for_test(
        listener: impl Into<Arc<UnixListener>>,
        socket: SocketPath,
        target: AgentListener,
        runtime: Arc<RwLock<Arc<Runtime>>>,
        ingress_peers: Arc<external_ingress::Peers>,
    ) -> Self {
        Self::start(listener, socket, target, runtime, ingress_peers)
    }

    #[cfg(any(test, feature = "runtime-tests"))]
    #[doc(hidden)]
    pub fn listener_for_test(&self) -> &Arc<UnixListener> {
        &self.listener
    }

    #[cfg(any(test, feature = "runtime-tests"))]
    #[doc(hidden)]
    pub fn agent_id_for_test(&self) -> &str {
        &self.agent_id
    }

    #[cfg(any(test, feature = "runtime-tests"))]
    #[doc(hidden)]
    pub fn source_id_for_test(&self) -> Option<&str> {
        self.source_id.as_deref()
    }

    #[cfg(any(test, feature = "runtime-tests"))]
    #[doc(hidden)]
    pub fn stop_for_test(&self) -> &Arc<watch::Sender<bool>> {
        &self.stop
    }

    #[cfg(any(test, feature = "runtime-tests"))]
    #[doc(hidden)]
    pub fn task_for_test(&self) -> &JoinHandle<()> {
        &self.task
    }

    fn start_with_job(
        listener: impl Into<Arc<UnixListener>>,
        socket: SocketPath,
        target: AgentListener,
        runtime: Arc<RwLock<Arc<Runtime>>>,
        ingress_peers: Arc<external_ingress::Peers>,
        job: Option<jobs::network::Authority>,
    ) -> Self {
        let listener = listener.into();
        let agent_id = target.agent_id.clone();
        let source_id = target.source_id();
        let (stop, receiver) = watch::channel(false);
        let stop = Arc::new(stop);
        let task = tokio::spawn(accept_agents(
            listener.clone(),
            target,
            runtime,
            ingress_peers,
            Arc::downgrade(&stop),
            receiver,
            job,
        ));
        Self {
            listener,
            agent_id,
            source_id,
            stop,
            task,
            socket,
        }
    }

    fn retire(self) -> (Arc<UnixListener>, SocketPath, JoinHandle<()>) {
        let _ = self.stop.send(true);
        (self.listener, self.socket, self.task)
    }

    fn stop(self) -> JoinHandle<()> {
        let (listener, socket, task) = self.retire();
        drop(listener);
        drop(socket);
        task
    }

    #[doc(hidden)]
    pub fn stop_delegated(self) -> JoinHandle<()> {
        self.stop()
    }
}

async fn accept_agents(
    listener: Arc<UnixListener>,
    target: AgentListener,
    runtime: Arc<RwLock<Arc<Runtime>>>,
    ingress_peers: Arc<external_ingress::Peers>,
    stop_signal: std::sync::Weak<watch::Sender<bool>>,
    mut stop: watch::Receiver<bool>,
    job: Option<jobs::network::Authority>,
) {
    let mut connections = JoinSet::new();
    let job_connection = job.is_some();
    loop {
        tokio::select! {
            biased;
            _ = stop.changed() => break,
            accepted = listener.accept() => match accepted {
                Ok((socket, _)) => {
                    let pending = match ingress_peers.claim(&socket, &target) {
                        Ok(pending) => pending,
                        Err(error) => { eprintln!("external UDS ingress rejected: {error}"); continue; }
                    };
                    let external = pending.is_some();
                    let identity = ConnectionIdentity {
                        ingress_binding: pending.as_ref().map(|peer| peer.binding.clone()),
                        agent_id: target.agent_id.clone(),
                        authorization_principal: job.as_ref().map(|job| job.principal.clone()),
                        policy_checks: job.as_ref().map(|job| job.checks.clone()).unwrap_or_default(),
                        run: job.as_ref().map(|job| job.run.clone()).or_else(|| runtime.read().ok().and_then(|runtime| {
                            if external { None } else { runtime.policy.as_ref()?.agent_run(&target.agent_id) }
                        })),
                        connection_id: format!("conn-{}", uuid::Uuid::new_v4().simple()),
                        source_id: if external { None } else { target.source_id() },
                    };
                    let connection = runtime.read().ok().and_then(|runtime| {
                        runtime.connection_events.as_ref().map(|events| match pending.as_ref() {
                            Some(peer) => events.tcp_ingress(&identity, peer.local, peer.remote),
                            None => events.ingress(&identity, &socket),
                        })
                    });
                    if let Some(peer) = pending && peer.accepted.send(connection.clone()).is_err() { continue; }
                    // Register before spawning so even an unpolled canceled
                    // task owns cleanup. One guard spans all inner upgrades.
                    let memory = match runtime.read() {
                        Ok(runtime) => Some(memory_runtime::Client::new(
                            &runtime,
                            &identity.connection_id,
                        )),
                        Err(_) => {
                            let _ = writeln!(
                                std::io::stderr().lock(),
                                "Memory monitor runtime unavailable"
                            );
                            None
                        }
                    };
                    let connection_runtime = runtime.clone();
                    let connection_stop = stop.clone();
                    let publication_transport = job.as_ref().and_then(|job| job.publication_transport.clone());
                    connections.spawn(async move {
                        let _memory = memory;
                        let tasks = connection_tasks::ConnectionTasks::new(connection_stop.clone());
                        if let Some(transport) = publication_transport {
                            let _ = tasks.publication_transport.set(transport);
                        }
                        if let Some(connection) = &connection {
                            let _ = tasks.ingress.set(connection.clone());
                        }
                        let disconnect_monitor = monitor_agent_disconnect(&socket, &tasks);
                        let driver_tasks = tasks.clone();
                        let stream = connection_events::observe(Box::new(socket), connection.clone());
                        let driver_connection = connection.clone();
                        tasks
                            .run(async move {
                                let result = serve_connection(
                                    stream,
                                    identity,
                                    connection_runtime,
                                    connection_stop,
                                    driver_tasks,
                                )
                                .await;
                                if let Err(error) = &result
                                    && let Some(connection) = driver_connection
                                {
                                    connection.http_error(error.as_ref());
                                }
                                result
                            }, job_connection)
                            .await;
                        if let Some(disconnect_monitor) = disconnect_monitor {
                            disconnect_monitor.abort();
                            let _ = disconnect_monitor.await;
                        }
                        drop(connection);
                    });
                }
                Err(error) => {
                    eprintln!("listener accept failed: {error}");
                    // A failed listener cannot leave a healthy readiness marker behind.
                    if let Ok(snapshot) = runtime.read() {
                        clear_readiness(&snapshot.config.readiness_file, &snapshot.instance_id);
                    }
                    break;
                }
            },
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result { eprintln!("agent connection task failed: {error}"); }
            }
        }
    }
    drop(listener);
    // Cleanup supervisors are never aborted. Job transports cancel immediately;
    // ordinary agent transports retain their grace. Both join before client drop.
    if let Some(stop_signal) = stop_signal.upgrade() {
        stop_signal.send_replace(true);
    }
    while connections.join_next().await.is_some() {}
}

/// Hyper cannot poll an HTTP/1 read side while the current service future is
/// pending. Keep a duplicated descriptor solely for peer-close notification so
/// a long coordination wait observes a client that abandoned its connection.
/// The duplicate never consumes request bytes. Some Unix platforms report a
/// closed peer as readable rather than with POLLHUP, so a readable event is
/// confirmed with a non-consuming peek before cancellation.
fn peer_closed_after_readable_event(descriptor: libc::c_int) -> bool {
    let mut byte = 0_u8;
    unsafe {
        libc::recv(
            descriptor,
            std::ptr::addr_of_mut!(byte).cast(),
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        ) == 0
    }
}

fn poll_agent_disconnect(descriptor: libc::c_int) -> std::io::Result<bool> {
    let close_events = libc::POLLHUP | libc::POLLERR;
    let readable_event = libc::POLLIN;
    let mut descriptor_poll = libc::pollfd {
        fd: descriptor,
        events: readable_event,
        revents: 0,
    };
    let result = unsafe { libc::poll(&mut descriptor_poll, 1, 100) };
    if result < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let peer_closed =
        descriptor_poll.revents & close_events != 0 || peer_closed_after_readable_event(descriptor);
    if !peer_closed && descriptor_poll.revents & readable_event != 0 {
        // Hyper may leave a request byte unread while its service future is
        // pending. Preserve the poll timeout's cadence instead of spinning on
        // the byte, while continuing to request POLLIN so macOS reports a
        // later peer close that follows buffered data.
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(peer_closed)
}

fn monitor_agent_disconnect(
    socket: &impl AsRawFd,
    tasks: &Arc<connection_tasks::ConnectionTasks>,
) -> Option<tokio::task::JoinHandle<()>> {
    let descriptor = unsafe { libc::dup(socket.as_raw_fd()) };
    if descriptor < 0 {
        return None;
    }
    struct PollDescriptor(libc::c_int);
    impl Drop for PollDescriptor {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.0);
            }
        }
    }
    let descriptor = PollDescriptor(descriptor);
    let cancellation = tasks.cancellation_sender();
    let stopped = Arc::new(AtomicBool::new(false));
    let worker_stopped = stopped.clone();
    Some(tokio::spawn(async move {
        struct StopMonitor(Arc<AtomicBool>);
        impl Drop for StopMonitor {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let _stop_monitor = StopMonitor(stopped);
        let _ = tokio::task::spawn_blocking(move || {
            // Move the guard itself into the blocking closure. Capturing only
            // its raw field would drop the duplicate before poll starts.
            let descriptor = descriptor;
            loop {
                if worker_stopped.load(Ordering::Acquire) {
                    break;
                }
                match poll_agent_disconnect(descriptor.0) {
                    Ok(true) => {
                        cancellation.send_replace(true);
                        break;
                    }
                    Ok(false) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                        continue;
                    }
                    Err(_) => break,
                }
            }
        })
        .await;
    }))
}

async fn serve_connection(
    socket: tunnels::BoxStream,
    identity: ConnectionIdentity,
    runtime: Arc<RwLock<Arc<Runtime>>>,
    mut stop: watch::Receiver<bool>,
    upgrades: UpgradeTasks,
) -> Result<(), Error> {
    let request_upgrades = upgrades.clone();
    let service = service_fn(move |request| {
        http_support::serve_request(
            runtime.clone(),
            identity.clone(),
            request,
            request_upgrades.clone(),
        )
    });
    let connection = hyper::server::conn::http1::Builder::new()
        .preserve_header_case(true)
        .serve_connection(TokioIo::new(socket), service)
        .with_upgrades();
    tokio::pin!(connection);
    if *stop.borrow() {
        connection.as_mut().graceful_shutdown();
    }
    let result = tokio::select! {
        result = &mut connection => result,
        _ = stop.changed() => {
            connection.as_mut().graceful_shutdown();
            connection.await
        }
    };
    if let Err(error) = &result {
        eprintln!("agent HTTP connection: {error}");
    }
    result.map_err(Into::into)
}

type PreparedListeners = HashMap<PathBuf, (Arc<UnixListener>, SocketPath)>;

/// Owns listening sockets. Identity is fixed at accept, never taken from client bytes.
pub struct Proxy {
    runtime: Arc<RwLock<Arc<Runtime>>>,
    listeners: HashMap<PathBuf, RunningListener>,
    #[doc(hidden)]
    pub ingress_bindings: HashMap<String, external_ingress::Running>,
    #[doc(hidden)]
    pub ingress_peers: Arc<external_ingress::Peers>,
    #[doc(hidden)]
    pub admin: Option<admin_listener::Running>,
    capture: Option<packet_capture::Running>,
    command_centre_share: Option<command_centre::Publication>,
    draining: Vec<JoinHandle<()>>,
    default_via: String,
    readiness_file: PathBuf,
    circuit_snapshots: Option<circuit_runtime::Snapshots>,
    resource_sampling: Option<operator_stats::resources::Sampling>,
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    heap_release: Option<heap_release::HeapRelease>,
    #[doc(hidden)]
    pub service_files: Option<services::CatalogMetadata>,
    #[doc(hidden)]
    pub service_check_at: Option<tokio::time::Instant>,
    #[doc(hidden)]
    pub policy_check_at: Option<tokio::time::Instant>,
    lifecycle: Box<dyn proxy_lifecycle::ProxyLifecycle>,
}

impl Proxy {
    #[cfg(any(test, feature = "runtime-tests"))]
    #[doc(hidden)]
    pub fn listeners_for_test(&self) -> &HashMap<PathBuf, RunningListener> {
        &self.listeners
    }

    #[cfg(test)]
    async fn start(config: Config) -> Result<Self, Error> {
        Self::start_with_ports(
            config,
            test_handlers::admin_router,
            test_handlers::http_handler(),
            coord_support::noop_coord(),
            proxy_lifecycle::default_lifecycle(),
            approvals::outcome_port::default_outcomes(),
            jobs::default_jobs(),
        )
        .await
    }

    #[cfg(all(any(test, feature = "runtime-tests"), target_os = "linux"))]
    #[doc(hidden)]
    pub fn has_coord_delivery(&self) -> bool {
        self.lifecycle.has_coord_delivery()
    }

    pub async fn start_with_handlers(
        config: Config,
        admin_router: admin_support::AdminRouter,
        http: Arc<dyn http_support::HttpHandler>,
    ) -> Result<Self, Error> {
        Self::start_with_ports(
            config,
            admin_router,
            http,
            coord_support::noop_coord(),
            proxy_lifecycle::default_lifecycle(),
            approvals::outcome_port::default_outcomes(),
            jobs::default_jobs(),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn start_with_ports(
        mut config: Config,
        admin_router: admin_support::AdminRouter,
        http: Arc<dyn http_support::HttpHandler>,
        coord: Arc<dyn coord_support::CoordRuntimePort>,
        lifecycle: Box<dyn proxy_lifecycle::ProxyLifecycle>,
        approval_outcomes: Arc<dyn approvals::outcome_port::ApprovalOutcomePort>,
        job_runtime: Arc<dyn jobs::JobRuntimePort>,
    ) -> Result<Self, Error> {
        let mut startup = startup_timings::StartupTimings::new("proxy");
        config.validate()?;
        let capture_tcp = packet_capture::bind_tcp(&mut config).await;
        let capture_address = capture_tcp
            .as_ref()
            .and_then(|listener| listener.as_ref().ok())
            .map(|listener| listener.endpoint);
        let prepared_admin = admin_listener::Prepared::bind(&config).await?;
        startup.record("validation_admin_bind");
        let admin_address = prepared_admin
            .as_ref()
            .map(admin_listener::Prepared::address);
        let command_centre = prepared_admin
            .as_ref()
            .and_then(admin_listener::Prepared::command_centre);
        let event_address = prepared_admin
            .as_ref()
            .and_then(admin_listener::Prepared::event_address);
        let default_via = uuid::Uuid::new_v4().simple().to_string();
        let (runtime, service_files) = {
            let config = config.clone();
            let default_via = default_via.clone();
            tokio::task::spawn_blocking(move || {
                let mut service_files = None;
                let runtime = Runtime::load(
                    config,
                    &default_via,
                    None,
                    http,
                    coord,
                    approval_outcomes,
                    job_runtime,
                    admin_address,
                    event_address,
                    capture_address,
                    &mut service_files,
                )?;
                policy_runtime::accepted(runtime.policy.as_deref(), &runtime.audit);
                memory_runtime::running(&runtime);
                Ok::<_, Error>((Arc::new(runtime), service_files))
            })
            .await??
        };
        startup.record("runtime_load");
        let mut proxy = Self {
            runtime: Arc::new(RwLock::new(runtime)),
            listeners: HashMap::new(),
            ingress_bindings: HashMap::new(),
            ingress_peers: Arc::default(),
            admin: None,
            capture: None,
            command_centre_share: None,
            draining: Vec::new(),
            default_via,
            readiness_file: config.readiness_file.clone(),
            circuit_snapshots: None,
            resource_sampling: None,
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            heap_release: None,
            service_check_at: service_files.as_ref().map(|_| tokio::time::Instant::now()),
            service_files,
            lifecycle,
            policy_check_at: config
                .policy_file
                .as_ref()
                .map(|_| tokio::time::Instant::now()),
        };
        // A readiness marker is useful only after all configured sockets have bound.
        // Keep the prepared operator socket locally owned until agent binds succeed.
        let additions = proxy.prepare_listeners(&config)?;
        let ingress = external_ingress::prepare(&proxy.ingress_bindings, &config)?;
        {
            let current = proxy
                .runtime
                .read()
                .map_err(|_| "runtime write lock poisoned")?;
            current
                .admin_shield
                .protect_ingress_endpoints(external_ingress::endpoints(&ingress)?);
        }
        proxy.lifecycle.recover_work(&proxy.runtime);
        proxy.commit_listeners(&config, additions);
        proxy.commit_ingress(&config, ingress);
        proxy.capture = packet_capture::Running::start(
            &proxy
                .runtime
                .read()
                .map_err(|_| "runtime read lock poisoned")?
                .clone(),
            capture_tcp,
        );
        proxy.admin =
            prepared_admin.map(|listener| listener.start(proxy.runtime.clone(), admin_router));
        if let (Some(host), Some(admin), Some(events)) =
            (command_centre.as_ref(), admin_address, event_address)
        {
            proxy.command_centre_share =
                command_centre::Publication::start(host, admin.port(), events.port()).await?;
        }
        proxy.write_readiness()?;
        if circuit_runtime::state_path(&config).is_some() {
            proxy.circuit_snapshots =
                Some(circuit_runtime::Snapshots::start(proxy.runtime.clone())?);
        }
        startup.record("listeners_readiness");
        proxy.resource_sampling = Some(operator_stats::resources::start(proxy.runtime.clone()));
        proxy.lifecycle.start_background(&proxy.runtime)?;
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        {
            proxy.heap_release = heap_release::HeapRelease::start();
        }
        Ok(proxy)
    }

    fn write_readiness(&self) -> Result<(), Error> {
        let temporary = self
            .readiness_file
            .with_extension(format!("{}.tmp", std::process::id()));
        let mut marker = json!({
            "ready": true, "pid": std::process::id(), "backend": "rust-m2",
            "instance_id": self.default_via, "listeners": self.listeners.len(),
        });
        marker["ingress_bindings"] = external_ingress::status(
            &self.ingress_bindings,
            &self
                .runtime
                .read()
                .map_err(|_| "runtime read lock poisoned")?
                .config,
        );
        if let Some(reload_id) = &self
            .runtime
            .read()
            .map_err(|_| "runtime read lock poisoned")?
            .config
            .reload_id
        {
            marker["reload_id"] = Value::from(reload_id.clone());
        }
        if let Some(address) = self
            .capture
            .as_ref()
            .and_then(|running| running.capture.tcp_endpoint)
        {
            marker["capture_tcp_address"] = json!(address.address);
        }
        if let Some(listener) = &self.admin {
            marker["admin_port"] = Value::from(listener.address().port());
        }
        std::fs::write(&temporary, serde_json::to_vec(&marker)?)?;
        std::fs::rename(temporary, &self.readiness_file)?;
        Ok(())
    }

    fn prepare_listeners(&self, config: &Config) -> Result<PreparedListeners, Error> {
        // Bind every new path before changing active identities or readiness.
        let mut additions = HashMap::new();
        for entry in &config.listeners {
            let reusable = self
                .listeners
                .get(&entry.socket_path)
                .map(|listener| listener.socket.is_current())
                .transpose()?
                .unwrap_or(false);
            if !reusable {
                let (listener, socket) = SocketPath::bind(&entry.socket_path)?;
                additions.insert(entry.socket_path.clone(), (Arc::new(listener), socket));
            }
        }
        Ok(additions)
    }

    fn commit_listeners(&mut self, config: &Config, mut additions: PreparedListeners) {
        let removed: Vec<PathBuf> = self
            .listeners
            .iter()
            .filter(|(path, listener)| {
                additions.contains_key(*path)
                    || listener.task.is_finished()
                    || !config.listeners.iter().any(|entry| {
                        &entry.socket_path == *path
                            && entry.agent_id == listener.agent_id
                            && entry.source_id() == listener.source_id
                    })
            })
            .map(|(path, _)| path.clone())
            .collect();
        for path in removed {
            let previous = self.listeners.remove(&path).unwrap();
            if config
                .listeners
                .iter()
                .any(|entry| entry.socket_path == path)
                && !additions.contains_key(&path)
            {
                // Transfer the existing socket and its inode owner. Existing
                // clients drain with their accepted identity; only future
                // accepts use the replacement identity/source configuration.
                let (listener, socket, task) = previous.retire();
                self.draining.push(task);
                additions.insert(path, (listener, socket));
            } else {
                self.draining.push(previous.stop());
            }
        }
        for entry in &config.listeners {
            if let Some((listener, socket)) = additions.remove(&entry.socket_path) {
                self.listeners.insert(
                    entry.socket_path.clone(),
                    RunningListener::start(
                        listener,
                        socket,
                        entry.clone(),
                        self.runtime.clone(),
                        self.ingress_peers.clone(),
                    ),
                );
            }
        }
    }

    async fn reap_listeners(&mut self) {
        let mut index = 0;
        while index < self.draining.len() {
            if self.draining[index].is_finished() {
                if let Err(error) = self.draining.swap_remove(index).await {
                    eprintln!("draining listener failed: {error}");
                }
            } else {
                index += 1;
            }
        }
    }

    /// Wait for the next process-owned catalog check. With no configured
    /// catalog this stays pending. The caller can cancel this wait on shutdown
    /// or explicit reload, then arm it again with the accepted configuration.
    #[cfg(any(test, feature = "runtime-tests"))]
    pub fn runtime_for_test(&self) -> RuntimeState {
        self.runtime.clone()
    }

    pub async fn wait_for_service_catalog_check(&self) {
        match self.service_check_at {
            Some(deadline) => tokio::time::sleep_until(deadline).await,
            None => std::future::pending::<()>().await,
        }
    }

    /// Check configured service files and publish one complete candidate when
    /// their metadata changed. Embedded callers must drive this check; the
    /// native executable does so in its sole configuration control loop.
    pub async fn reload_services_if_changed(&mut self) -> Result<bool, Error> {
        let result = (|| {
            let previous = self
                .runtime
                .read()
                .map_err(|_| "runtime read lock poisoned")?
                .clone();
            let result = self.reload_service_policy(&previous);
            if let Err(error) = &result
                && let Ok(current) = self.runtime.write()
            {
                current.record_service_reload(Some(error));
            }
            result
        })();
        // Source waits after every attempt, including rejection. Missed checks
        // never produce a burst of catch-up loads.
        self.service_check_at = self
            .service_files
            .as_ref()
            .map(|_| tokio::time::Instant::now() + Duration::from_secs(2));
        result
    }

    fn reload_service_policy(&mut self, previous: &Runtime) -> Result<bool, Error> {
        let config = &previous.config;
        match (
            &config.gateway_builtin_services_dir,
            &config.gateway_services_dir,
        ) {
            (Some(builtin), Some(user)) => {
                let files = services::scan_service_files(builtin, user)?;
                if self.service_files.as_ref() == Some(&files) {
                    Ok(false)
                } else {
                    // A reached load consumes its pre-read metadata, including
                    // when a later policy compile rejects the candidate.
                    let registry =
                        load_service_catalog(config, &previous.audit, &mut self.service_files)?;
                    if config.native_product {
                        return reload_native_policy(&self.runtime, registry);
                    }
                    let policy = policy_runtime::load(
                        config
                            .policy_file
                            .as_ref()
                            .ok_or("service catalog requires policy_file")?,
                        registry,
                        Some(
                            previous
                                .policy
                                .as_ref()
                                .ok_or("service catalog requires policy")?,
                        ),
                        &previous.audit,
                    )?;
                    self.publish_policy(previous, policy, true)?;
                    Ok(true)
                }
            }
            _ => Ok(false),
        }
    }

    /// Wait for the next baseline/addons/list check. Without a configured native
    /// policy this remains pending; the control loop can cancel it on shutdown.
    pub async fn wait_for_policy_check(&self) {
        match self.policy_check_at {
            Some(deadline) => tokio::time::sleep_until(deadline).await,
            None => std::future::pending::<()>().await,
        }
    }

    /// Reload a changed baseline against the accepted service registry. Keep
    /// file observation and publication separate from catalog change detection.
    pub async fn reload_policy_if_changed(&mut self) -> Result<bool, Error> {
        let result = async {
            let catalogue_result = self.lifecycle.reconcile_catalogues(&self.runtime);
            let root = self.runtime.read().ok().and_then(|runtime| {
                runtime
                    .config
                    .native_product
                    .then(|| {
                        runtime
                            .config
                            .policy_file
                            .as_deref()
                            .and_then(Path::parent)
                            .map(Path::to_owned)
                    })
                    .flatten()
            });
            let lifecycle_configured = root.is_some();
            if let Some(root) = root {
                self.lifecycle.poll_feeds(root.clone()).await;
                let services = {
                    let runtime = self
                        .runtime
                        .read()
                        .map_err(|_| "runtime read lock poisoned")?;
                    external_ingress::status(&self.ingress_bindings, &runtime.config)
                };
                self.lifecycle
                    .poll_signals(root, self.runtime.clone(), services)
                    .await;
            }
            let result = (|| {
                let previous = self
                    .runtime
                    .read()
                    .map_err(|_| "runtime read lock poisoned")?
                    .clone();
                let Some(policy) = previous.policy.as_ref() else {
                    return Ok(false);
                };
                if !policy.baseline_files_changed()? {
                    return Ok(false);
                }
                if previous.config.native_product {
                    return reload_native_policy(&self.runtime, None);
                }
                let candidate = policy_runtime::load(
                    previous
                        .config
                        .policy_file
                        .as_ref()
                        .ok_or("policy requires policy_file")?,
                    policy.gateway().and_then(|gateway| gateway.registry()),
                    Some(policy),
                    &previous.audit,
                )?;
                self.publish_policy(&previous, candidate, false)?;
                Ok(true)
            })();
            let result = match (catalogue_result, result) {
                (_, Err(error)) | (Err(error), _) => Err(error),
                (Ok(catalogue), Ok(policy)) => Ok(catalogue || policy),
            };
            // Native compilation emits policy_loaded before activation. A later
            // failure must remain visible without recording policy or error text.
            if lifecycle_configured
                && result.is_err()
                && let Ok(current) = self.runtime.read()
            {
                let mut event = audit::Event::new(
                    "ops.policy_error",
                    audit::Kind::Ops,
                    audit::Severity::High,
                    "Native policy watcher reload failed",
                );
                event.details =
                    json!({"native_watcher":"failed","runtime_id":current.instance_id}).into();
                let _ = current.audit.emit(event);
            }
            if lifecycle_configured {
                self.lifecycle.poll_scheduled(self.runtime.clone()).await;
            }
            result
        }
        .await;
        // Every attempt owns its next deadline, including an early catalogue
        // failure or poisoned lock. Pace retries from completion.
        self.policy_check_at = self
            .policy_check_at
            .map(|_| tokio::time::Instant::now() + Duration::from_secs(2));
        result
    }

    #[doc(hidden)]
    pub fn publish_policy(
        &self,
        previous: &Runtime,
        policy: policy::Policy,
        catalogue_changed: bool,
    ) -> Result<(), Error> {
        // The candidate observed the policy file when it was compiled. Keep
        // that watermark: an admin authorization can commit while the grant
        // store reloads, and the next watcher check must see that later write.
        let runtime = Arc::new(prepare_policy_runtime(previous, policy)?);
        let publish = |view: Option<grants::PublishedGrants>| {
            let mut runtime = runtime.as_ref().clone();
            if view.is_some() {
                runtime.gateway_grant_view = view;
            }
            let runtime = Arc::new(runtime);
            let mut current = self
                .runtime
                .write()
                .map_err(|_| "runtime write lock poisoned")?;
            runtime.configure_declarations()?;
            if catalogue_changed {
                runtime.record_service_reload(None);
            }
            *current = runtime.clone();
            Ok(())
        };
        if let (Some(store), Some(policy)) =
            (runtime.gateway_grants.as_ref(), runtime.policy.as_deref())
        {
            store.publish_policy(policy, publish)?;
        } else {
            publish(None)?;
        }
        policy_runtime::accepted(runtime.policy.as_deref(), &runtime.audit);
        Ok(())
    }

    pub async fn reload(&mut self, config: Config) -> Result<(), Error> {
        let revision = self
            .runtime
            .read()
            .ok()
            .map(|runtime| runtime.configuration_revision);
        let result = self.reload_configuration(config).await;
        if let Err(error) = &result
            && let Ok(current) = self.runtime.write()
            && Some(current.configuration_revision) == revision
        {
            // A later readiness failure does not undo an accepted catalogue.
            current.record_service_reload(Some(error));
        }
        result
    }

    async fn reload_configuration(&mut self, config: Config) -> Result<(), Error> {
        let previous = self
            .runtime
            .read()
            .map_err(|_| "runtime read lock poisoned")?
            .clone();
        let mut service_files = None;
        let runtime = Arc::new(Runtime::load(
            config.clone(),
            &self.default_via,
            Some(&previous),
            previous.http.after_reload(),
            previous.coord.after_reload(&config),
            previous.approval_outcomes.clone(),
            previous.job_runtime.clone(),
            self.admin.as_ref().map(admin_listener::Running::address),
            self.admin
                .as_ref()
                .and_then(admin_listener::Running::event_address),
            None,
            &mut service_files,
        )?);
        let additions = self.prepare_listeners(&config)?;
        let ingress = external_ingress::prepare(&self.ingress_bindings, &config)?;
        let ingress_endpoints = external_ingress::endpoints(&ingress)?;
        if self.circuit_snapshots.is_none() && circuit_runtime::state_path(&config).is_some() {
            self.circuit_snapshots = Some(circuit_runtime::Snapshots::start(self.runtime.clone())?);
        }
        let released;
        let publish = |view: Option<grants::PublishedGrants>| {
            let mut runtime = runtime.as_ref().clone();
            if view.is_some() {
                runtime.gateway_grant_view = view;
            }
            let runtime = Arc::new(runtime);
            // Completion, admission and snapshots all retain this same lock
            // through their state operation. Publish the selected file's state
            // and configuration together, preserving counters and settings.
            let state = self.runtime.clone();
            let mut current = state.write().map_err(|_| "runtime write lock poisoned")?;
            let old_path = circuit_runtime::state_path(&current.config);
            let new_path = circuit_runtime::state_path(&runtime.config);
            if old_path != new_path {
                let changed = runtime.circuits.replace_state_file(
                    old_path,
                    new_path,
                    circuit_runtime::now(),
                    &mut rand::random::<f64>,
                )?;
                if changed.previous_save_failed {
                    eprintln!("Circuit previous state snapshot failed");
                }
                if changed.load_failed {
                    eprintln!("Circuit state load failed");
                }
            }
            // Publish current declaration defaults on the process owner. A
            // POST whose body spans this reload uses these latest settings;
            // existing declarations retain their original expiry and context.
            runtime.configure_declarations()?;
            runtime.flow_recorder.set_enabled(config.flow_store_enabled);
            runtime
                .traffic_view
                .configure(config.flow_pruner_max, config.flow_pruner_max_body_bytes);
            runtime.withhold_revoked_approval_results(&current)?;
            // No fallible preparation remains before topology/runtime publication.
            clear_readiness(&self.readiness_file, &self.default_via);
            runtime
                .admin_shield
                .protect_ingress_endpoints(ingress_endpoints);
            self.commit_listeners(&config, additions);
            let released = self.commit_ingress(&config, ingress);
            runtime.record_service_reload(None);
            *current = runtime.clone();
            Ok(released)
        };
        released = if let (Some(store), Some(policy)) =
            (runtime.gateway_grants.as_ref(), runtime.policy.as_deref())
        {
            store.publish_policy(policy, publish)?
        } else {
            publish(None)?
        };
        for stopped in released {
            stopped
                .await
                .map_err(|_| "ingress binding accept task failed during stop")?;
        }
        policy_runtime::accepted(runtime.policy.as_deref(), &runtime.audit);
        self.service_check_at = service_files.as_ref().map(|_| tokio::time::Instant::now());
        self.service_files = service_files;
        if previous.config.policy_file != config.policy_file {
            self.lifecycle.reset_feed_refresh();
            self.lifecycle.reset_signal_follow();
            self.policy_check_at = config
                .policy_file
                .as_ref()
                .map(|_| tokio::time::Instant::now());
        }
        if self.readiness_file != config.readiness_file {
            clear_readiness(&self.readiness_file, &self.default_via);
            self.readiness_file = config.readiness_file;
        }
        let result = self.write_readiness();
        self.reap_listeners().await;
        result
    }

    #[doc(hidden)]
    pub fn clear_credential_guard_for_test(&self) {
        let mut generation = self.runtime.write().unwrap();
        Arc::make_mut(&mut generation).credential_guard = None;
    }

    #[doc(hidden)]
    pub fn replace_traces_for_test(&self, traces: safeyolo_request_trace::TraceStore) {
        let mut generation = self.runtime.write().unwrap();
        Arc::make_mut(&mut generation).traces = Arc::new(traces);
    }

    #[doc(hidden)]
    pub fn proxy_latency(&self) -> Arc<proxy_latency::ProxyLatency> {
        self.runtime.read().unwrap().proxy_latency.clone()
    }

    #[doc(hidden)]
    pub fn instance_id(&self) -> String {
        self.runtime.read().unwrap().instance_id.clone()
    }

    pub async fn shutdown(mut self) {
        if let Some(task) = self.resource_sampling.take() {
            task.stop().await;
        }
        self.lifecycle.reset_feed_refresh();
        self.lifecycle.reset_signal_follow();
        clear_readiness(&self.readiness_file, &self.default_via);
        let credential_activation = self
            .runtime
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .credential_activation
            .clone();
        credential_activation.close();
        let service_mutations = self
            .runtime
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .service_mutations
            .clone();
        service_mutations.stop_admission().await;
        self.lifecycle.stop_federation();
        if let Some(share) = self.command_centre_share.take() {
            share.stop().await;
        }
        if let Some(listener) = self.admin.take() {
            self.draining.push(listener.stop());
        }
        for (_, listener) in self.listeners.drain() {
            self.draining.push(listener.stop());
        }
        for (_, binding) in self.ingress_bindings.drain() {
            let (task, _) = binding.stop();
            self.draining.push(task);
        }
        self.runtime
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .http
            .clear();
        for task in self.draining.drain(..) {
            if let Err(error) = task.await {
                eprintln!("listener shutdown failed: {error}");
            }
        }
        // Include sockets returned during drain and drivers from retained
        // pre-reload runtimes. Await their destructors before audit admission closes.
        let http = self
            .runtime
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .http
            .clone();
        http.shutdown().await;
        if let Some(capture) = self.capture.take() {
            capture.stop().await;
        }
        let check_tasks = self
            .runtime
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .check_tasks
            .clone();
        while let Some(result) = std::future::poll_fn(|cx| {
            check_tasks
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .poll_join_next(cx)
        })
        .await
        {
            if let Err(error) = result {
                eprintln!("policy check cleanup task failed: {error}");
            }
        }

        let job_config = self
            .runtime
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .config
            .native_config_path
            .clone();
        self.lifecycle.cleanup_job_templates(job_config).await;
        service_mutations.drain().await;
        let coord = self
            .runtime
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .coord
            .clone();
        coord.shutdown().await;
        self.lifecycle.stop_coord_delivery().await;
        let recorder = self
            .runtime
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .flow_recorder
            .clone();
        if !tokio::task::spawn_blocking(move || recorder.shutdown())
            .await
            .unwrap_or(false)
        {
            eprintln!("Flow writer shutdown did not complete");
        }
        if let Some(snapshots) = self.circuit_snapshots.take()
            && tokio::task::spawn_blocking(move || snapshots.stop())
                .await
                .is_err()
        {
            eprintln!("Circuit snapshot shutdown failed");
        }
        let audit = self
            .runtime
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .audit
            .clone();
        if !matches!(
            tokio::task::spawn_blocking(move || audit.shutdown(Duration::from_secs(5))).await,
            Ok(Ok(true))
        ) {
            eprintln!("Audit writer shutdown did not complete");
        }
        self.lifecycle.shutdown_presentations().await;
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        clear_readiness(&self.readiness_file, &self.default_via);
        self.lifecycle.abort_presentations();
        for (_, listener) in self.listeners.drain() {
            drop(listener.stop());
        }
        for (_, binding) in self.ingress_bindings.drain() {
            drop(binding.stop());
        }
    }
}

#[cfg(any(test, feature = "runtime-tests"))]
pub(crate) mod test_handlers {
    use super::*;
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, Response, StatusCode, body::Incoming};
    #[cfg(test)]
    use std::pin::Pin;
    use std::sync::Arc;

    struct NoopHttpHandler;

    impl http_support::HttpHandler for NoopHttpHandler {
        fn after_reload(&self) -> Arc<dyn http_support::HttpHandler> {
            Arc::new(Self)
        }
        fn clear(&self) {}
        fn shutdown(&self) -> http_support::ShutdownFuture<'_> {
            Box::pin(async {})
        }
        fn serve_request(
            &self,
            _runtime: Arc<Runtime>,
            _state: RuntimeState,
            _identity: ConnectionIdentity,
            _request: Request<Incoming>,
            _upgrades: UpgradeTasks,
        ) -> http_support::RequestFuture {
            Box::pin(async {
                Ok(Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .body(
                        Full::new(bytes::Bytes::from_static(b"test HTTP handler unavailable"))
                            .map_err(|never| match never {})
                            .boxed(),
                    )
                    .expect("static noop HTTP response"))
            })
        }
    }

    pub(crate) fn http_handler() -> Arc<dyn http_support::HttpHandler> {
        Arc::new(NoopHttpHandler)
    }

    #[cfg(test)]
    pub(crate) fn admin_router<'a>(
        _request: Request<Incoming>,
        _expected_token: &'a str,
        _context: admin_support::OperatorContext<'a>,
    ) -> Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<Response<admin_support::AdminBody>, admin_support::Error>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async {
            Ok(admin_support::response(
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({"error": "test admin router unavailable"}),
            ))
        })
    }
}

#[cfg(any(test, feature = "runtime-tests"))]
#[doc(hidden)]
pub mod listener_test_support {
    pub use super::socket_path::SocketPath;

    pub fn peer_closed_after_readable_event(descriptor: libc::c_int) -> bool {
        super::peer_closed_after_readable_event(descriptor)
    }

    pub fn poll_agent_disconnect(descriptor: libc::c_int) -> std::io::Result<bool> {
        super::poll_agent_disconnect(descriptor)
    }

    pub fn monitor_agent_disconnect(
        socket: &impl std::os::unix::io::AsRawFd,
        tasks: &std::sync::Arc<super::connection_tasks::ConnectionTasks>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        super::monitor_agent_disconnect(socket, tasks)
    }
}

#[cfg(test)]
mod active_policy_tests;

#[cfg(test)]
#[path = "../component-tests/runtime/native_configuration.rs"]
mod native_configuration_tests;
