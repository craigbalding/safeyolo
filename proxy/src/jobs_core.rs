//! Core job specification schemas, input staging helpers, delegated listener
//! authority, and the [`JobRuntimePort`] boundary retained in
//! `safeyolo-proxy-runtime`. Full job execution (gVisor, Hyperlight, macOS VZ,
//! mediated service proxy, and scheduled jobs) lives in `safeyolo-jobs-signals`.

use std::{collections::BTreeMap, future::Future, path::Path, pin::Pin, sync::Arc};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Error, RuntimeState, admin_support as admin_api};

#[path = "jobs/input.rs"]
#[doc(hidden)]
pub mod input;

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Privilege {
    #[default]
    Unprivileged,
    GuestRoot,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedArtifact {
    pub path: std::path::PathBuf,
    pub sha256: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum JobEngine {
    #[default]
    Platform,
    Hyperlight {
        runtime: PinnedArtifact,
        guest: PinnedArtifact,
        function: String,
        #[serde(default = "reuse_initialization")]
        reuse_initialization: bool,
    },
    HyperlightUnikraft {
        runtime: PinnedArtifact,
        checker: PinnedArtifact,
        #[serde(default = "reuse_initialization")]
        reuse_initialization: bool,
    },
}

fn reuse_initialization() -> bool {
    true
}

impl JobEngine {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Platform if cfg!(target_os = "macos") => "vz",
            Self::Platform => "gvisor",
            Self::Hyperlight { .. } => "hyperlight",
            Self::HyperlightUnikraft { .. } => "hyperlight-unikraft",
        }
    }
}

fn memory_mb() -> u64 {
    4096
}

fn hyperlight_artifacts(engine: &JobEngine) -> Option<(&PinnedArtifact, &PinnedArtifact)> {
    match engine {
        JobEngine::Platform => None,
        JobEngine::Hyperlight { runtime, guest, .. } => Some((runtime, guest)),
        JobEngine::HyperlightUnikraft {
            runtime, checker, ..
        } => Some((runtime, checker)),
    }
}

fn sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn validate_hyperlight_spec(spec: &JobSpec) -> Result<(), Error> {
    let Some((runtime, artifact)) = hyperlight_artifacts(&spec.engine) else {
        return Ok(());
    };
    if !cfg!(any(
        target_os = "linux",
        all(target_os = "macos", target_arch = "aarch64")
    )) || !cfg!(any(target_arch = "x86_64", target_arch = "aarch64"))
    {
        return Err(
            "Hyperlight jobs require Linux x86_64/aarch64 with KVM or Apple-silicon macOS with HVF"
                .into(),
        );
    }
    if spec.privilege != Privilege::Unprivileged {
        return Err("Hyperlight jobs cannot supply Unix guest-root privilege".into());
    }
    if !sha256_hex(&runtime.sha256) || !sha256_hex(&artifact.sha256) {
        return Err("Hyperlight runtime and checker artifacts need full SHA-256 digests".into());
    }
    if let JobEngine::Hyperlight { function, .. } = &spec.engine
        && (function.is_empty() || function.contains('\0'))
    {
        return Err("core Hyperlight needs a guest ABI function name".into());
    }
    usize::try_from(spec.memory_mb)?
        .checked_mul(1024 * 1024)
        .ok_or("Hyperlight memory size overflow")?;
    Ok(())
}

/// The trusted broker owns the definition and the mapping from facts to a verdict.
/// In particular, gate_id is provenance, not a grant of gate capabilities.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JobSpec {
    #[serde(default)]
    pub engine: JobEngine,
    pub gate_id: String,
    pub argv: Vec<String>,
    pub timeout_seconds: u64,
    pub max_input_bytes: u64,
    pub max_input_entries: u64,
    pub retain_bytes: usize,
    #[serde(default = "memory_mb")]
    pub memory_mb: u64,
    #[serde(default)]
    pub privilege: Privilege,
    /// Explicit host delegation of the saved gate policy through the proxy.
    #[serde(default)]
    pub network: bool,
    /// Hyperlight host calls through the delegated proxy; never guest sockets.
    #[serde(default)]
    pub mediated_services: Option<mediated::ServiceLimits>,
}

impl JobSpec {
    /// Resolve only adopted artifact paths, relative to the trusted spec file.
    #[doc(hidden)]
    pub fn resolve_artifacts(&mut self, directory: &Path) {
        let pair = match &mut self.engine {
            JobEngine::Platform => return,
            JobEngine::Hyperlight { runtime, guest, .. } => (runtime, guest),
            JobEngine::HyperlightUnikraft {
                runtime, checker, ..
            } => (runtime, checker),
        };
        for artifact in [pair.0, pair.1] {
            if artifact.path.is_relative() {
                artifact.path = directory.join(&artifact.path);
            }
        }
    }

    #[doc(hidden)]
    pub fn validate(&self) -> Result<(), Error> {
        if self.gate_id.is_empty()
            || self.argv.is_empty()
            || self.argv[0].is_empty()
            || self.argv.iter().any(|arg| arg.contains('\0'))
            || self.timeout_seconds == 0
            || self.memory_mb == 0
        {
            return Err(
                "job needs a gate_id, executable argv, positive timeout_seconds and memory_mb"
                    .into(),
            );
        }
        validate_hyperlight_spec(self)?;
        if let Some(limits) = &self.mediated_services {
            limits.validate()?;
            if matches!(self.engine, JobEngine::Platform) || self.network {
                return Err(
                    "mediated_services requires a Hyperlight engine with network=false".into(),
                );
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Outcome {
    Exit { code: i32 },
    Signal { number: i32 },
    Timeout,
    Interrupted { signal: i32 },
}

/// Raw OS wait status, separate from deadline/cancellation and guest reports.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HelperProcessStatus {
    Exit { code: i32 },
    Signal { number: i32 },
}

#[derive(Debug, Serialize)]
pub struct Output {
    pub bytes: u64,
    pub sha256: String,
    pub retained_base64: String,
}

#[derive(Debug, Serialize)]
pub struct JobResult {
    pub engine: String,
    /// Hyperlight observes the helper's OS status separately from VM reports.
    pub outcome_source: String,
    pub runtime_report: Option<Value>,
    pub helper_process_status: Option<HelperProcessStatus>,
    pub run_id: String,
    pub gate_id: String,
    pub gate_definition_sha256: String,
    /// Stable gate name; network jobs also use it for policy authorization.
    pub gate_principal: String,
    pub authorization_principal: Option<String>,
    pub service_evidence: Vec<mediated::ServiceEvidence>,
    pub rootfs: Value,
    pub input_sha256: String,
    pub started_unix_ms: u128,
    pub ended_unix_ms: u128,
    pub outcome: Option<Outcome>,
    /// An incomplete or inconsistent observer result must never become success.
    /// Keep any exact channel result and captured streams for diagnosis.
    pub observation_error: Option<String>,
    pub stdout: Output,
    pub stderr: Output,
}

#[doc(hidden)]
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub mod mediated {
    use super::*;

    pub const MESSAGE_BYTES: usize = 48 * 1024;

    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct ServiceLimits {
        pub services: Vec<String>,
        pub max_calls: usize,
        pub max_request_bytes: usize,
        pub max_response_bytes: usize,
    }

    impl ServiceLimits {
        pub fn validate(&self) -> Result<(), Error> {
            if self.services.is_empty()
                || self.services.iter().any(String::is_empty)
                || self.max_calls == 0
                || self.max_request_bytes == 0
                || self.max_request_bytes > MESSAGE_BYTES
                || self.max_response_bytes == 0
                || self
                    .max_calls
                    .checked_mul(self.max_response_bytes)
                    .is_none()
            {
                return Err("mediated_services needs named services, positive call/byte limits and max_request_bytes <= 49152".into());
            }
            Ok(())
        }
    }

    /// All identity, timing and transport fields are written by the host adapter.
    #[derive(Clone, Debug, Serialize)]
    pub struct ServiceEvidence {
        pub id: String,
        pub service: String,
        pub method: String,
        pub url: String,
        pub policy_hash: String,
        pub configuration_sha256: String,
        pub request_sha256: String,
        pub request_bytes: usize,
        pub request_body_base64: String,
        pub request_headers: BTreeMap<String, String>,
        pub started_at_ms: u128,
        pub ended_at_ms: Option<u128>,
        pub request_started: bool,
        pub status: Option<u16>,
        pub blocked_by: Option<String>,
        pub response_bytes: Option<usize>,
        pub response_sha256: Option<String>,
        pub source_revision: Option<String>,
        pub response_date: Option<String>,
        pub last_modified: Option<String>,
        pub retained_base64: Option<String>,
        pub error: Option<String>,
        pub effect_outcome: String,
    }
}

#[doc(hidden)]
pub mod scheduled {
    use super::*;
    use std::path::PathBuf;

    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[doc(hidden)]
    pub struct Configuration {
        pub spec: PathBuf,
        pub schedule: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub timezone: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub window_seconds: Option<u64>,
        #[serde(default)]
        pub paused: bool,
        #[serde(default)]
        pub results: Vec<Destination>,
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[doc(hidden)]
    pub struct Destination {
        #[serde(skip_serializing_if = "Option::is_none")]
        pub room: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub file: Option<PathBuf>,
        #[serde(default)]
        pub when: When,
    }

    #[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq)]
    #[serde(rename_all = "snake_case")]
    #[doc(hidden)]
    pub enum When {
        #[default]
        Always,
        Failure,
    }

    #[doc(hidden)]
    pub fn configuration(value: &Value) -> Result<Configuration, Error> {
        let config: Configuration = serde_json::from_value(value.clone())?;
        crate::host_lifecycle::scheduled::validate_schedule(
            &config.schedule,
            config.timezone.as_deref(),
        )?;
        if config.spec.as_os_str().is_empty()
            || config.window_seconds == Some(0)
            || config
                .window_seconds
                .is_some_and(|s| s > i64::MAX as u64 / 1000)
        {
            return Err(
                "job schedule needs a spec path and a positive window within the host clock".into(),
            );
        }
        for destination in &config.results {
            if destination.room.is_some() == destination.file.is_some()
                || destination.room.as_ref().is_some_and(|s| s.is_empty())
                || destination
                    .file
                    .as_ref()
                    .is_some_and(|p| p.as_os_str().is_empty())
            {
                return Err(
                    "each job result destination needs exactly one nonempty room or file".into(),
                );
            }
        }
        Ok(config)
    }
}

#[doc(hidden)]
pub mod network {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt, time::Duration};

    pub const ROUTE: &str = "/admin/jobs/delegate";

    #[derive(Clone)]
    #[doc(hidden)]
    pub struct Authority {
        pub principal: String,
        pub run: crate::host_runs::AgentRun,
        pub checks: Vec<String>,
        pub publication_transport: Option<Arc<safeyolo_github_checks::transport::Transport>>,
    }

    pub fn route(path: &str) -> bool {
        path == ROUTE
    }

    fn same_policy(state: &RuntimeState, runtime: &crate::Runtime) -> bool {
        state
            .read()
            .is_ok_and(|current| match (&current.policy, &runtime.policy) {
                (Some(current), Some(expected)) => Arc::ptr_eq(current, expected),
                _ => false,
            })
    }

    #[doc(hidden)]
    pub async fn wait_policy_change(state: &RuntimeState, runtime: &crate::Runtime) {
        let mut changes = tokio::time::interval(Duration::from_millis(25));
        loop {
            changes.tick().await;
            if !same_policy(state, runtime) {
                return;
            }
        }
    }

    #[doc(hidden)]
    pub fn start_delegated_listener(
        state: RuntimeState,
        socket_path: &Path,
        authority: Authority,
    ) -> Result<crate::RunningListener, Error> {
        let (listener, socket) = crate::SocketPath::bind(socket_path)?;
        fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;
        Ok(crate::RunningListener::start_with_job(
            listener,
            socket,
            crate::AgentListener {
                agent_id: authority.run.agent.clone(),
                socket_path: socket_path.to_owned(),
                source_id: None,
            },
            state,
            Arc::default(),
            Some(authority),
        ))
    }

    /// Native policy collection owns this ephemeral delegation just as the host job
    /// caller owns its management connection. It creates no agent or saved grant.
    #[doc(hidden)]
    pub fn local(
        state: RuntimeState,
        gate_id: &str,
        checks: Vec<String>,
        socket_path: &Path,
        publication_transport: Option<Arc<safeyolo_github_checks::transport::Transport>>,
    ) -> Result<(crate::RunningListener, Authority), Error> {
        let run_id = uuid::Uuid::new_v4().simple().to_string();
        if gate_id.is_empty()
            || run_id.len() != 32
            || !run_id.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("job delegation requires a gate ID and a 32-digit run ID".into());
        }
        let name = format!("job-{run_id}");
        let authority = Authority {
            principal: format!("gate:{gate_id}"),
            checks,
            publication_transport,
            run: crate::host_runs::AgentRun {
                agent: name.clone(),
                agent_id: name,
                run_id,
            },
        };
        Ok((
            start_delegated_listener(state, socket_path, authority.clone())?,
            authority,
        ))
    }
}

pub type JobFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Narrow domain port for running adopted check jobs and serving authenticated
/// job-delegation upgrades owned above `safeyolo-proxy-runtime`.
pub trait JobRuntimePort: Send + Sync {
    fn run_check<'a>(
        &'a self,
        config: &'a Path,
        spec: &'a JobSpec,
        input: &'a Path,
        cancel: tokio::sync::watch::Receiver<bool>,
        checks: &'a [String],
    ) -> JobFuture<'a, Result<JobResult, Error>>;

    fn serve_delegation<'a>(
        &'a self,
        request: hyper::Request<hyper::body::Incoming>,
        state: RuntimeState,
        token: &'a str,
        stop: tokio::sync::watch::Receiver<bool>,
        tasks: &'a crate::admin_listener::ListenerTasks,
    ) -> JobFuture<'a, Result<hyper::Response<admin_api::AdminBody>, admin_api::Error>>;
}

/// Fail-closed default [`JobRuntimePort`] for isolated `safeyolo-proxy-runtime`
/// tests and builds without `safeyolo-jobs-signals`.
#[derive(Default)]
pub struct NoopJobRuntime;

impl JobRuntimePort for NoopJobRuntime {
    fn run_check<'a>(
        &'a self,
        _config: &'a Path,
        _spec: &'a JobSpec,
        _input: &'a Path,
        _cancel: tokio::sync::watch::Receiver<bool>,
        _checks: &'a [String],
    ) -> JobFuture<'a, Result<JobResult, Error>> {
        Box::pin(async { Err("job execution runtime is unavailable".into()) })
    }

    fn serve_delegation<'a>(
        &'a self,
        _request: hyper::Request<hyper::body::Incoming>,
        _state: RuntimeState,
        _token: &'a str,
        _stop: tokio::sync::watch::Receiver<bool>,
        _tasks: &'a crate::admin_listener::ListenerTasks,
    ) -> JobFuture<'a, Result<hyper::Response<admin_api::AdminBody>, admin_api::Error>> {
        use bytes::Bytes;
        use http_body_util::{BodyExt, Full};
        Box::pin(async {
            Ok(hyper::Response::builder()
                .status(hyper::StatusCode::SERVICE_UNAVAILABLE)
                .header("content-type", "application/json")
                .body(
                    Full::new(Bytes::from(
                        json!({"error":"job delegation runtime is unavailable"}).to_string(),
                    ))
                    .map_err(|never| match never {})
                    .boxed(),
                )
                .expect("fixed job delegation fallback response"))
        })
    }
}

pub fn default_jobs() -> Arc<dyn JobRuntimePort> {
    Arc::new(NoopJobRuntime)
}
