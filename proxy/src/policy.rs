//! Native proxy-policy evaluation over the configured policy_file.
//!
//! Decisions keep the former Python PolicyEngine.evaluate_request behaviour,
//! including its exact index case sensitivity, shared host budgets and separate
//! CONNECT counters. Credential and gateway decisions share the same rule matcher
//! and budget state. File-backed host lists and IAM task overlays retain
//! production precedence. Each action supplies only the context that the former
//! Python action supplied. Credential detection, service route compilation,
//! addon enforcement and PDP effect mapping live elsewhere.
//! Host deadlines are enforced at decision time. Loading and reloading also
//! prune expired entries; decision-time checks do not change saved policy.

use std::{
    fmt,
    path::{Path, PathBuf},
    sync::Arc,
};

use indexmap::IndexMap;
use serde::Deserialize;
use serde_json::{Map, Value};

pub mod authority;
mod baseline;
pub mod capabilities;
pub mod checks;
pub(crate) mod circuit_settings;
pub mod delegation;
pub use delegation::IssuedAccess;
pub mod evidence;
pub(crate) mod expiry;
mod model_json;
pub mod native;
mod sensor_config;
pub mod snapshot;
mod source;
mod stats;
pub mod support;
mod test_context_targets;
pub mod toml_format;
pub(crate) mod watch;

#[cfg(any(test, feature = "runtime-tests"))]
thread_local! {
    static AFTER_BASELINE_READ: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
    static AFTER_EXPIRY_READ: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

#[cfg(any(test, feature = "runtime-tests"))]
#[doc(hidden)]
pub fn after_next_baseline_read(callback: impl FnOnce() + 'static) {
    AFTER_BASELINE_READ.with(|pending| {
        assert!(pending.replace(Some(Box::new(callback))).is_none());
    });
}

#[cfg(any(test, feature = "runtime-tests"))]
#[doc(hidden)]
pub fn after_next_expiry_read(callback: impl FnOnce() + 'static) {
    AFTER_EXPIRY_READ.with(|pending| {
        assert!(pending.replace(Some(Box::new(callback))).is_none());
    });
}

#[cfg(any(test, feature = "runtime-tests"))]
fn run_after_expiry_read() {
    AFTER_EXPIRY_READ.with(|pending| {
        if let Some(callback) = pending.borrow_mut().take() {
            callback();
        }
    });
}
use baseline::{Baseline, Builder as BaselineBuilder};
use safeyolo_policy::values::{
    boolean, object, positive_integer, string, string_array, string_list,
};
pub use safeyolo_policy::{
    Addon, BudgetResetError, BudgetStatsError, CredentialRequest, Decision, Effect, ErrorKind,
    GatewayRequest, NetworkRequest, PolicyError, RiskyRouteRequest,
};
use safeyolo_policy::{Evaluation, exact_resource, specificity_score};
pub use safeyolo_policy::{glob, host_matches, split_destination};
use source::ParsedPolicy;
pub(crate) use source::{TemporalValue, TimestampPaths};
pub use stats::EngineStatsError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Toml,
    Yaml,
    Json,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaselineSerializationError {
    NonJsonTimestamp,
}

/// Reached native load phase, not an inferred Python exception class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PolicyLoadStage {
    Read,
    Decode(Format),
    JsonNull,
    Document,
    Prepare,
}

pub(crate) struct PolicyLoadError {
    pub stage: PolicyLoadStage,
    pub error: PolicyError,
}
impl fmt::Debug for PolicyLoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("PolicyLoadError")
            .field(&self.stage)
            .finish()
    }
}
impl fmt::Display for PolicyLoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("baseline policy load failed")
    }
}
impl std::error::Error for PolicyLoadError {}

fn load_error(stage: PolicyLoadStage, error: PolicyError) -> PolicyLoadError {
    PolicyLoadError { stage, error }
}

type Result<T> = std::result::Result<T, PolicyError>;

fn invalid(message: impl Into<String>) -> PolicyError {
    PolicyError {
        kind: ErrorKind::Invalid,
        message: message.into(),
    }
}
fn unsupported(message: impl Into<String>) -> PolicyError {
    PolicyError {
        kind: ErrorKind::Unsupported,
        message: message.into(),
    }
}

/// One proxy permission representation and one atomic GCRA state map.
#[derive(Clone)]
pub struct Policy {
    native: Option<native::Snapshot>,
    checks: Arc<checks::Checks>,
    baseline: Option<Arc<Baseline>>,
    baseline_path: Option<PathBuf>,
    file_times: Option<watch::PolicyFileTimes>,
    list_files: IndexMap<String, HostList>,
    gateway: Option<Arc<crate::services::GatewaySnapshot>>,
    evaluation: Evaluation,
    task: Option<TaskPolicy>,
    cached_hash: CachedHash,
}

#[derive(Default)]
struct CachedHash(std::sync::OnceLock<String>);

impl Clone for CachedHash {
    fn clone(&self) -> Self {
        Self(std::sync::OnceLock::new())
    }
}

impl CachedHash {
    fn new() -> Self {
        Self(std::sync::OnceLock::new())
    }

    fn get_or_init(&self, init: impl FnOnce() -> String) -> &String {
        self.0.get_or_init(init)
    }
}

type HostListReferences = Vec<(Option<String>, Option<f64>)>;

#[derive(Default)]
struct ExpandedHostLists {
    files: IndexMap<String, HostList>,
    deferred: Vec<DeferredListHost>,
}

/// A list member becomes eligible after every earlier entry for the same
/// pattern and agent has expired. Permanent earlier entries still hide it.
struct DeferredListHost {
    pattern: String,
    agent: Option<String>,
    config: Value,
    timestamps: TimestampPaths,
    active_from_ms: f64,
}

/// The shared list compiler retains the exact inputs and interpreted members
/// of the published policy. Native show compares these inputs without reload.
#[derive(Clone, PartialEq)]
struct HostList {
    path: PathBuf,
    source: zeroize::Zeroizing<String>,
    hosts: Vec<String>,
    managed: Option<crate::policy_feeds::List>,
    /// None means a global host reference; otherwise only these agents use it.
    agents: Option<Vec<String>>,
    /// Each reference retains its own agent and deadline. A shared feed can
    /// outlive one reference while another reference still needs its guard.
    references: HostListReferences,
}
impl HostList {
    fn applies(&self, agent: Option<&str>, now_ms: f64) -> bool {
        self.references.iter().any(|(scope, deadline)| {
            scope.as_deref().is_none_or(|scope| Some(scope) == agent)
                && deadline.is_none_or(|deadline| now_ms < deadline)
        })
    }
}

impl fmt::Debug for Policy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Policy")
            .field("rules", &self.evaluation.permission_count())
            .field("baseline", &self.baseline.is_some())
            .field("task", &self.task.is_some())
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
struct TaskPolicy {
    id: Option<String>,
    baseline: Arc<Baseline>,
    evaluation: Evaluation,
    path: Option<PathBuf>,
}

/// Validate a registered task without compiling or activating its permissions.
/// The operator registry retains the supplied JSON rather than this temporary
/// canonical model. Validation uses the same schema helpers as policy loading.
pub(crate) fn validate_task_document(value: &Value) -> Result<usize> {
    let source = object(value, "task policy")?;
    let mut builder = BaselineBuilder::new(source, false, &TimestampPaths::default())?;
    if let Some(permissions) = source.get("permissions") {
        let permissions = permissions
            .as_array()
            .ok_or_else(|| invalid("permissions must be an array"))?;
        for permission in permissions {
            builder.push(baseline::permission(permission)?, false);
        }
    }
    let model = builder.finish()?;
    Ok(model.value["permissions"]
        .as_array()
        .expect("canonical permissions are an array")
        .len())
}

pub(crate) fn validate_task_id(task: &str) -> Result<()> {
    if task.is_empty()
        || task.len() > 128
        || !task.as_bytes()[0].is_ascii_alphanumeric()
        || !task
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return Err(invalid("invalid task identifier"));
    }
    Ok(())
}

impl Policy {
    pub(super) fn invalidate_hash(&mut self) {
        self.cached_hash = CachedHash::new();
    }

    pub(crate) fn bind_registered_task(&mut self, task_id: &str) {
        if let Some(task) = &mut self.task {
            task.id = Some(task_id.into());
        }
    }

    #[doc(hidden)]
    pub fn host_gateway_revision(&self) -> String {
        crate::host_execution::revision(&(
            self.work_authority_digest(),
            self.task
                .as_ref()
                .map(|task| (&task.id, &task.baseline.value)),
        ))
    }

    /// An initialized local engine without a configured baseline defaults to
    /// denial while the baseline API reports null.
    pub fn unconfigured() -> Self {
        let mut policy = Self::from_document(
            ParsedPolicy {
                document: Map::new(),
                timestamps: TimestampPaths::default(),
            },
            None,
            None,
            true,
            None,
        )
        .expect("empty policy matches its schema");
        policy.baseline = None;
        policy.invalidate_hash();
        policy
    }

    pub fn parse(source: &str, format: Format) -> Result<Self> {
        Self::parse_at(source, format, current_time_ms())
    }

    #[cfg(any(test, feature = "runtime-tests"))]
    pub fn with_baseline_path_for_test(mut self, path: PathBuf) -> Self {
        self.baseline_path = Some(path);
        self
    }

    pub fn parse_at(source: &str, format: Format, now_ms: f64) -> Result<Self> {
        Self::parse_with_registry_at(source, format, None, now_ms)
    }

    /// Load one baseline against an already committed service registry.
    pub fn parse_with_registry_at(
        source: &str,
        format: Format,
        registry: Option<Arc<crate::services::Registry>>,
        now_ms: f64,
    ) -> Result<Self> {
        let mut parsed = parse_policy_document(source, format)?;
        prune_parsed_document(&mut parsed, now_ms)?;
        Self::from_document(parsed, None, registry, false, None)
    }

    /// Reloaded rule snapshots keep the same host/global budget counters.
    pub fn reload_from_source_at(&self, source: &str, format: Format, now_ms: f64) -> Result<Self> {
        let mut replacement = Self::parse_with_registry_at(
            source,
            format,
            self.gateway.as_ref().and_then(|gateway| gateway.registry()),
            now_ms,
        )?;
        replacement.evaluation.retain_state(&self.evaluation);
        replacement.baseline_path = self.baseline_path.clone();
        replacement.file_times = self.file_times.clone();
        replacement.task = self.task.clone();
        replacement.invalidate_hash();
        Ok(replacement)
    }

    /// File-backed reload also rereads sibling addon defaults. This read-only
    /// loader does not acquire the approval transaction's file lock.
    pub fn reload_from_path_at(&self, path: &Path, now_ms: f64) -> Result<Self> {
        self.reload_from_path_with_registry_at(
            path,
            self.gateway.as_ref().and_then(|gateway| gateway.registry()),
            now_ms,
        )
    }

    /// Replace a registry and baseline together, preserving shared counters and
    /// the current task only when the complete load candidate succeeds.
    pub fn reload_from_path_with_registry_at(
        &self,
        path: &Path,
        registry: Option<Arc<crate::services::Registry>>,
        now_ms: f64,
    ) -> Result<Self> {
        self.reload_baseline_at(path, registry, now_ms, false)
            .map_err(|error| error.error)
    }

    /// Runtime also persists expired TOML entries. Public file loaders remain
    /// read-only and return their original policy error without phase metadata.
    pub(crate) fn reload_baseline_at(
        &self,
        path: &Path,
        registry: Option<Arc<crate::services::Registry>>,
        now_ms: f64,
        persist_expired_hosts: bool,
    ) -> std::result::Result<Self, PolicyLoadError> {
        let mut replacement =
            Self::load_baseline_at(path, registry, now_ms, persist_expired_hosts)?;
        replacement.evaluation.retain_state(&self.evaluation);
        replacement.task = self.task.clone();
        replacement.invalidate_hash();
        Ok(replacement)
    }

    /// Load the Runtime candidate against a watermark captured before its
    /// source read. Only a replacement written by this same expiry pass may
    /// advance that watermark.
    pub(crate) fn load_runtime_baseline_at(
        path: &Path,
        registry: Option<Arc<crate::services::Registry>>,
        now_ms: f64,
        previous: Option<&Policy>,
        times: &mut watch::PolicyFileTimes,
    ) -> std::result::Result<Self, PolicyLoadError> {
        let mut replacement =
            Self::load_baseline_at_with_times(path, registry, now_ms, true, Some(times))?;
        if let Some(previous) = previous {
            replacement.evaluation.retain_state(&previous.evaluation);
            replacement.task = previous.task.clone();
            replacement.invalidate_hash();
        }
        Ok(replacement)
    }

    /// Task loading uses the shipped IAM schema. Host-centric task keys are
    /// ignored by Python's UnifiedPolicy loader and are not compiled here.
    pub fn with_task_source(&self, source: &str, format: Format) -> Result<Self> {
        let mut parsed = parse_policy_document(source, format)?;
        for key in ["hosts", "agents", "lists", "global_budget"] {
            parsed.document.shift_remove(key);
            parsed.timestamps.remove_under(&[key]);
        }
        safeyolo_policy::validate_task_addons(parsed.document.get("addons"))?;
        let task = Self::from_document(parsed, None, None, true, None)?;
        let mut replacement = self.clone();
        replacement.task = Some(TaskPolicy {
            id: None,
            baseline: task.baseline.expect("loaded task has a canonical model"),
            evaluation: task.evaluation,
            path: None,
        });
        replacement.invalidate_hash();
        Ok(replacement)
    }

    /// Compile one already registered operator document at the explicit
    /// activation boundary. Serialization is only the bridge from the raw
    /// JSON owner to the existing canonical task loader; the loader remains
    /// the sole validator and matcher compiler.
    #[doc(hidden)]
    pub fn with_task_document(&self, document: &Value) -> Result<Self> {
        let source = serde_json::to_string(document)
            .map_err(|error| invalid(format!("task policy JSON encoding failed: {error}")))?;
        self.with_task_source(&source, Format::Json)
    }

    pub fn with_task_path(&self, path: &Path) -> Result<Self> {
        let source = std::fs::read_to_string(path).map_err(|error| PolicyError {
            kind: ErrorKind::Read,
            message: error.to_string(),
        })?;
        let format = match path.extension().and_then(|value| value.to_str()) {
            Some("toml") => Format::Toml,
            Some("yaml" | "yml") => Format::Yaml,
            _ => Format::Json,
        };
        let mut replacement = self.with_task_source(&source, format)?;
        replacement.task.as_mut().expect("task was loaded").path = Some(path.to_owned());
        Ok(replacement)
    }

    /// Reload the task independently, matching the production loader's separate
    /// baseline/task success boundaries. An error leaves this snapshot valid.
    pub fn reload_task(&self) -> Result<Self> {
        match self.task.as_ref().and_then(|task| task.path.as_deref()) {
            Some(path) => self.with_task_path(path),
            None => Ok(self.clone()),
        }
    }

    pub fn without_task(&self) -> Self {
        let mut replacement = self.clone();
        replacement.task = None;
        replacement.invalidate_hash();
        replacement
    }

    pub fn from_path(path: &Path) -> Result<Self> {
        Self::from_path_at(path, current_time_ms())
    }

    pub fn from_path_at(path: &Path, now_ms: f64) -> Result<Self> {
        Self::from_path_with_registry_at(path, None, now_ms)
    }

    /// The caller supplies the same service registry used by gateway selection.
    pub fn from_path_with_registry_at(
        path: &Path,
        registry: Option<Arc<crate::services::Registry>>,
        now_ms: f64,
    ) -> Result<Self> {
        Self::load_baseline_at(path, registry, now_ms, false).map_err(|error| error.error)
    }

    /// Keep disk pruning at the reached source load phase. Only Runtime opts
    /// into that write; candidate rejection later in the load does not undo it.
    pub(crate) fn load_baseline_at(
        path: &Path,
        registry: Option<Arc<crate::services::Registry>>,
        now_ms: f64,
        persist_expired_hosts: bool,
    ) -> std::result::Result<Self, PolicyLoadError> {
        Self::load_baseline_at_with_times(path, registry, now_ms, persist_expired_hosts, None)
    }

    fn load_baseline_at_with_times(
        path: &Path,
        registry: Option<Arc<crate::services::Registry>>,
        now_ms: f64,
        persist_expired_hosts: bool,
        times: Option<&mut watch::PolicyFileTimes>,
    ) -> std::result::Result<Self, PolicyLoadError> {
        let source = std::fs::read_to_string(path).map_err(|error| {
            load_error(
                PolicyLoadStage::Read,
                PolicyError {
                    kind: ErrorKind::Read,
                    message: error.to_string(),
                },
            )
        })?;
        #[cfg(any(test, feature = "runtime-tests"))]
        AFTER_BASELINE_READ.with(|pending| {
            if let Some(callback) = pending.borrow_mut().take() {
                callback();
            }
        });
        let format = match path.extension().and_then(|extension| extension.to_str()) {
            Some("toml") => Format::Toml,
            Some("yaml" | "yml") => Format::Yaml,
            _ => Format::Json,
        };
        let mut parsed = parse_policy_document_staged(&source, format)?;
        // Production expires baseline entries before merging addon defaults or
        // opening list files, so an expired reference cannot require its file.
        let expired = prune_parsed_document(&mut parsed, now_ms)
            .map_err(|error| load_error(PolicyLoadStage::Prepare, error))?;
        if persist_expired_hosts && matches!(format, Format::Toml) && !expired.is_empty() {
            // Source persists the removed names before addon/list processing or
            // validation. A later rejected candidate does not undo this write.
            let replacement_time = expiry::persist_expired_hosts(path, &expired, Some(&source))
                .map_err(|error| load_error(PolicyLoadStage::Prepare, error))?;
            if let (Some(replacement_time), Some(times)) = (replacement_time, times) {
                times.record_own_expiry_write(replacement_time);
            }
        }
        // Existing loader merges sibling addons.yaml defaults before compilation.
        let addons = path.with_file_name("addons.yaml");
        if addons.exists() && addons != path {
            let defaults = std::fs::read_to_string(addons)
                .ok()
                .and_then(|source| parse_policy_document(&source, Format::Yaml).ok());
            if let Some(defaults) = defaults {
                parsed = merge_parsed_defaults(parsed, defaults)
                    .map_err(|error| load_error(PolicyLoadStage::Prepare, error))?;
            }
        }
        let mut policy = Self::from_document(parsed, path.parent(), registry, false, None)
            .map_err(|error| load_error(PolicyLoadStage::Prepare, error))?;
        policy.baseline_path = Some(path.to_owned());
        Ok(policy)
    }

    /// Count the validated canonical permissions after host-centric simple-rule
    /// extraction, without serializing unrelated (possibly temporal) fields.
    pub fn baseline_permissions_count(&self) -> Option<usize> {
        self.baseline.as_ref().map(|baseline| {
            baseline.value["permissions"]
                .as_array()
                .expect("validated baseline permissions")
                .len()
        })
    }

    /// Count the canonical permissions contributed by the active task overlay.
    pub(crate) fn task_permissions_count(&self) -> Option<usize> {
        self.task.as_ref().map(|task| {
            task.baseline.value["permissions"]
                .as_array()
                .expect("validated task permissions")
                .len()
        })
    }

    fn from_document(
        parsed: ParsedPolicy,
        list_base_dir: Option<&Path>,
        registry: Option<Arc<crate::services::Registry>>,
        is_task: bool,
        gateway_policy: Option<&Self>,
    ) -> Result<Self> {
        Self::from_document_inputs(
            parsed,
            list_base_dir,
            registry,
            is_task,
            gateway_policy,
            true,
            None,
        )
    }

    fn from_document_inputs(
        mut parsed: ParsedPolicy,
        list_base_dir: Option<&Path>,
        registry: Option<Arc<crate::services::Registry>>,
        is_task: bool,
        gateway_policy: Option<&Self>,
        load_inputs: bool,
        captured_lists: Option<&IndexMap<String, HostList>>,
    ) -> Result<Self> {
        let document = &mut parsed.document;
        let timestamps = &mut parsed.timestamps;
        let expanded = expand_lists(document, list_base_dir, timestamps, captured_lists)?;
        let host_centric = document.contains_key("hosts");
        if host_centric {
            let global = document.get("global_budget").or_else(|| {
                document
                    .get("budgets")
                    .and_then(|budgets| budgets.get("network:request"))
            });
            if let Some(global) = global {
                positive_integer(global, "global network budget")?;
            }
        }
        if host_centric && document.contains_key("credentials") {
            source::validate_credential_source(&timestamps.projected(&["credentials"]))?;
        }
        if host_centric {
            source::validate_risk_timestamps(&timestamps.projected(&["gateway", "risk_appetite"]))?;
        }
        let mut view = BaselineBuilder::new(document, host_centric, timestamps)?;
        let global_budget = view.document["budgets"]
            .get("network:request")
            .map(|value| positive_integer(value, "global network budget"))
            .transpose()?;
        let mut policy = Self {
            native: None,
            checks: Arc::new(if load_inputs {
                checks::Checks::parse(document, list_base_dir)?
            } else {
                checks::Checks::parse_inputs(document, list_base_dir, false)?
            }),
            baseline: None,
            baseline_path: None,
            file_times: None,
            list_files: expanded.files,
            gateway: None,
            evaluation: Evaluation::new(global_budget),
            task: None,
            cached_hash: CachedHash::new(),
        };
        if let Some(hosts) = document.get("hosts") {
            policy.compile_hosts(
                object(hosts, "hosts")?,
                None,
                false,
                &mut view,
                &timestamps.projected(&["hosts"]),
                None,
            )?;
            policy.compile_risk_appetite(document.get("gateway"), &mut view)?;
            if let Some(agents) = document.get("agents") {
                for (agent, config) in object(agents, "agents")? {
                    if timestamps.value_at(&["agents", agent]).is_some() {
                        continue;
                    }
                    let Some(config) = config.as_object() else {
                        continue;
                    };
                    if let Some(egress) = config
                        .get("egress")
                        .filter(|value| matches!(value.as_str(), Some("allow" | "deny" | "prompt")))
                    {
                        if timestamps.key_at(&["agents", agent]).is_some() {
                            return Err(invalid("condition.agent must be a string"));
                        }
                        policy.emit_permission(
                            &serde_json::json!({
                                "action":"network:request", "resource":"*", "effect":egress,
                                "condition":{"agent":agent}
                            }),
                            &mut view,
                            false,
                            None,
                        )?;
                    }
                    if let Some(hosts) = config.get("hosts") {
                        policy.compile_hosts(
                            object(hosts, "agent hosts")?,
                            Some(agent),
                            timestamps.key_at(&["agents", agent]).is_some(),
                            &mut view,
                            &timestamps.projected(&["agents", agent, "hosts"]),
                            None,
                        )?;
                    }
                }
            }
            for entry in &expanded.deferred {
                policy.compile_hosts(
                    &Map::from_iter([(entry.pattern.clone(), entry.config.clone())]),
                    entry.agent.as_deref(),
                    entry
                        .agent
                        .as_deref()
                        .is_some_and(|agent| timestamps.key_at(&["agents", agent]).is_some()),
                    &mut view,
                    &entry.timestamps,
                    Some(entry.active_from_ms),
                )?;
            }
        } else if let Some(permissions) = document.get("permissions") {
            policy.compile_iam(
                permissions,
                &mut view,
                &timestamps.projected(&["permissions"]),
                None,
            )?;
        }
        if !is_task {
            let retained_gateway = gateway_policy
                .filter(|previous| previous.list_files.iter().eq(policy.list_files.iter()))
                .and_then(|previous| previous.gateway.clone());
            let gateway = match retained_gateway {
                Some(gateway) => gateway,
                None => Arc::new(
                    crate::services::GatewaySnapshot::from_typed_document(
                        document,
                        host_centric,
                        registry,
                        timestamps,
                        list_base_dir,
                    )
                    .map_err(|_| invalid("gateway snapshot failed to load"))?,
                ),
            };
            view.document["gateway"] = gateway.canonical_gateway().clone();
            view.timestamps.remove_under(&["gateway"]);
            view.timestamps
                .extend(gateway.canonical_timestamps().copy_under(&[], &["gateway"]));
            for route in gateway.compiled_routes() {
                policy.emit_gateway_route(route, &mut view);
            }
            policy.gateway = Some(gateway);
        }
        let baseline = view.finish()?;
        let fields = baseline.value.as_object().expect("canonical baseline");
        policy.evaluation.configure(fields)?;
        policy.evaluation.set_host_expiry(
            document
                .get("hosts")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
                .filter(|(pattern, config)| {
                    pattern.as_str() != "*"
                        && (config.get("bypass").is_some() || config.get("addons").is_some())
                })
                .filter_map(|(pattern, config)| {
                    host_expiry_ms(config).map(|deadline| (pattern.as_str(), deadline))
                }),
        );
        policy.baseline = Some(Arc::new(baseline));
        for entry in &expanded.deferred {
            if entry.agent.is_none()
                && entry.pattern != "*"
                && (entry.config.get("bypass").is_some() || entry.config.get("addons").is_some())
            {
                policy.evaluation.push_host_override(
                    &entry.pattern,
                    object(&entry.config, "host configuration")?,
                    entry.active_from_ms,
                    host_expiry_ms(&entry.config),
                )?;
            }
        }
        Ok(policy)
    }

    /// Borrow the internal canonical baseline. This value may contain gateway
    /// tokens and must not enter diagnostics or event logs. Agent responses
    /// must exclude credential-bearing fields.
    pub fn baseline(&self) -> std::result::Result<Option<&Value>, BaselineSerializationError> {
        if self
            .baseline
            .as_ref()
            .is_some_and(|baseline| !baseline.timestamps.is_empty())
        {
            return Err(BaselineSerializationError::NonJsonTimestamp);
        }
        Ok(self.baseline.as_ref().map(|baseline| &baseline.value))
    }

    /// Borrow the active gateway state without minting or reloading tokens.
    pub fn gateway(&self) -> Option<&crate::services::GatewaySnapshot> {
        self.gateway.as_deref()
    }

    fn compile_hosts(
        &mut self,
        hosts: &Map<String, Value>,
        agent: Option<&str>,
        agent_temporal: bool,
        view: &mut BaselineBuilder,
        timestamps: &TimestampPaths,
        active_from_ms: Option<f64>,
    ) -> Result<()> {
        let first_permission = self.evaluation.permission_count();
        if timestamps.value_at(&[]).is_some() {
            return Err(invalid("hosts must be a mapping"));
        }
        for (pattern, config) in hosts {
            let expires_at_ms = host_expiry_ms(config);
            if timestamps.key_at(&[pattern]).is_some() {
                return Err(invalid("host keys must be strings"));
            }
            let config_timestamps = timestamps.projected(&[pattern]);
            if config_timestamps.value_at(&[]).is_some() && agent.is_some() {
                continue;
            }
            source::validate_host_timestamps(
                &config_timestamps,
                pattern == "*" && agent.is_none(),
            )?;
            let empty = Map::new();
            let config = if config.is_null() {
                &empty
            } else {
                object(config, "host configuration")?
            };
            if agent.is_some()
                && config
                    .get("bypass")
                    .map(|value| {
                        string_array(value, "bypass")
                            .map(|values| values.iter().any(|value| value == "network_guard"))
                    })
                    .transpose()?
                    .unwrap_or(false)
            {
                return Err(unsupported(
                    "agent-host network bypass is not yet supported; the current compiler does not propagate it",
                ));
            }
            let (host, port) = split_destination(pattern)?;
            let rate = config
                .get("rate_limit")
                .map(|value| positive_integer(value, "host rate"))
                .transpose()?;
            if let (Some(rate), Some(global)) = (rate, self.evaluation.global_budget())
                && rate > global
            {
                return Err(invalid(format!(
                    "host rate {rate} exceeds global budget {global}"
                )));
            }
            if port.is_some()
                && let Some(egress) = config.get("egress")
            {
                safeyolo_policy::validate_egress_effect(egress)?;
            }
            if agent_temporal
                && (config.contains_key("rate_limit")
                    || config.contains_key("credentials")
                    || config.get("egress").is_some_and(|value| {
                        matches!(value.as_str(), Some("allow" | "deny" | "prompt"))
                    }))
            {
                return Err(invalid("condition.agent must be a string"));
            }
            let resource = if (pattern == "*" && agent.is_none()) || (port.is_some() && host == "*")
            {
                "*".to_owned()
            } else {
                format!("{}/*", if port.is_some() { &host } else { pattern })
            };
            let condition = || {
                let mut fields = Map::new();
                if let Some(port) = port {
                    fields.insert("port".into(), Value::from(port));
                }
                if let Some(agent) = agent {
                    fields.insert("agent".into(), Value::String(agent.into()));
                }
                if fields.is_empty() {
                    Value::Null
                } else {
                    Value::Object(fields)
                }
            };
            if port.is_some() {
                if config
                    .keys()
                    .any(|key| !matches!(key.as_str(), "egress" | "rate_limit" | "expires"))
                {
                    return Err(invalid(
                        "endpoint entries support only network egress and rate fields",
                    ));
                }
                let effect = config
                    .get("egress")
                    .and_then(Value::as_str)
                    .or_else(|| rate.map(|_| "allow"))
                    .ok_or_else(|| invalid("endpoint requires egress or a rate"))?;
                self.emit_permission(
                    &serde_json::json!({"action":"network:request", "resource":resource,
                    "effect":if effect == "allow" && rate.is_some() {"budget"} else {effect},
                    "budget":if effect == "allow" {rate} else {None}, "condition":condition()}),
                    view,
                    false,
                    expires_at_ms,
                )?;
                continue;
            }
            let mut credential = None;
            if pattern == "*" && agent.is_none() {
                if let Some(value) = config
                    .get("unknown_credentials")
                    .or_else(|| config.get("credentials"))
                    && matches!(value.as_str(), Some("prompt" | "deny"))
                {
                    credential = Some(
                        serde_json::json!({"action":"credential:use", "resource":"*", "effect":value}),
                    );
                }
            } else if let Some(value) = config.get("credentials") {
                let credentials = if value.is_string() {
                    Value::Array(vec![value.clone()])
                } else {
                    value.clone()
                };
                let mut fields = Map::new();
                fields.insert("credential".into(), credentials);
                if let Some(agent) = agent {
                    fields.insert("agent".into(), Value::String(agent.into()));
                }
                credential = Some(
                    serde_json::json!({"action":"credential:use", "resource":resource, "condition":fields}),
                );
            }
            if agent.is_none()
                && let Some(credential) = credential.as_ref()
            {
                self.emit_typed_permission_origin(
                    credential,
                    view,
                    false,
                    &TimestampPaths::default(),
                    credential["effect"] == "prompt",
                    expires_at_ms,
                )?;
                // The host-wide unknown-credential default is distinct from
                // an explicit credential permission. Recognized issuer exchanges
                // and authorized Codex logins skip only that default. Explicit
                // permissions, including denials and prompts, still match.
            }
            if let Some(effect) = config.get("egress").and_then(Value::as_str)
                && matches!(effect, "allow" | "deny" | "prompt")
                && (effect != "allow" || rate.is_none())
            {
                self.emit_permission(&serde_json::json!({"action":"network:request", "resource":resource, "effect":effect, "condition":condition()}), view, false, expires_at_ms)?;
            }
            if let Some(rate) = rate {
                self.emit_permission(&serde_json::json!({"action":"network:request", "resource":resource, "effect":"budget", "budget":rate, "condition":condition()}), view, false, expires_at_ms)?;
            }
            // The source agent compiler emits network rules before credentials.
            if agent.is_some()
                && let Some(credential) = credential.as_ref()
            {
                self.emit_typed_permission_origin(
                    credential,
                    view,
                    false,
                    &TimestampPaths::default(),
                    credential["effect"] == "prompt",
                    expires_at_ms,
                )?;
            }
            if agent.is_none()
                && pattern != "*"
                && active_from_ms.is_none()
                && (config.contains_key("bypass") || config.contains_key("addons"))
            {
                let fields = ["bypass", "addons"]
                    .into_iter()
                    .filter_map(|key| config.get(key).map(|value| (key.into(), value.clone())))
                    .collect();
                view.document
                    .get_mut("domains")
                    .and_then(Value::as_object_mut)
                    .ok_or_else(|| invalid("domains must be a table"))?
                    .insert(pattern.clone(), Value::Object(fields));
                view.timestamps.remove_under(&["domains", pattern]);
                for field in ["bypass", "addons"] {
                    view.timestamps.extend(
                        config_timestamps.copy_under(&[field], &["domains", pattern, field]),
                    );
                }
            }
            if let Some(rules) = config.get("rules")
                && agent.is_none()
            {
                self.compile_iam(
                    rules,
                    view,
                    &config_timestamps.projected(&["rules"]),
                    expires_at_ms,
                )?;
            }
        }
        if let Some(start) = active_from_ms {
            self.evaluation
                .set_permissions_active_from(first_permission, start);
        }
        Ok(())
    }

    fn compile_risk_appetite(
        &mut self,
        gateway: Option<&Value>,
        view: &mut BaselineBuilder,
    ) -> Result<()> {
        let Some(rules) = gateway
            .and_then(Value::as_object)
            .and_then(|gateway| gateway.get("risk_appetite"))
        else {
            return Ok(());
        };
        for rule in rules
            .as_array()
            .ok_or_else(|| invalid("risk_appetite must be an array"))?
        {
            let rule = object(rule, "risk appetite rule")?;
            let effect = match rule
                .get("decision")
                .map(|value| string(value, "risk decision"))
                .transpose()?
                .unwrap_or("require_approval")
            {
                "allow" => "allow",
                "require_approval" => "prompt",
                "deny" => "deny",
                _ => return Err(invalid("unknown risk appetite decision")),
            };
            // The host compiler accepts only these condition fields here. Raw
            // IAM rules can express method/path and the other schema fields.
            let condition: Map<String, Value> = [
                "tactics",
                "enables",
                "irreversible",
                "account",
                "agent",
                "service",
            ]
            .into_iter()
            .filter_map(|key| rule.get(key).map(|value| (key.to_owned(), value.clone())))
            .collect();
            let mut permission = serde_json::json!({"action":"gateway:risky_route", "resource":"*", "effect":effect});
            if !condition.is_empty() {
                permission["condition"] = Value::Object(condition);
            }
            self.emit_permission(&permission, view, false, None)?;
        }
        Ok(())
    }

    /// Accept routes already selected and compiled by the service module.
    /// Replacing generated routes preserves authored IAM rules. A baseline
    /// reload builds a fresh snapshot; its caller must compile its routes again.
    pub fn with_gateway_routes(&self, routes: &[crate::services::CompiledRoute]) -> Self {
        let mut replacement = self.clone();
        replacement.evaluation.remove_generated_routes();
        if self.baseline.is_none() {
            return replacement;
        }
        let baseline = self.baseline.as_deref().expect("configured baseline");
        let mut view = BaselineBuilder::from_baseline(baseline);
        for route in routes {
            replacement.emit_gateway_route(route, &mut view);
        }
        replacement.evaluation.sort();
        replacement.baseline = Some(Arc::new(
            view.finish().expect("previously validated baseline"),
        ));
        replacement.invalidate_hash();
        replacement
    }

    fn emit_gateway_route(
        &mut self,
        route: &crate::services::CompiledRoute,
        view: &mut BaselineBuilder,
    ) {
        let permission = serde_json::json!({"action":"gateway:request", "resource":format!("{}:{}", route.service, route.path),
            "effect":"allow", "condition":{"agent":route.agent, "method":route.methods, "capability":route.capability}});
        self.emit_permission(&permission, view, true, None)
            .expect("typed compiled route matches the permission schema");
    }

    fn compile_iam(
        &mut self,
        permissions: &Value,
        view: &mut BaselineBuilder,
        timestamps: &TimestampPaths,
        expires_at_ms: Option<f64>,
    ) -> Result<()> {
        if timestamps.value_at(&[]).is_some() {
            return Err(invalid("permissions must be an array"));
        }
        for (index, permission) in permissions
            .as_array()
            .ok_or_else(|| invalid("permissions must be an array"))?
            .iter()
            .enumerate()
        {
            self.emit_typed_permission_origin(
                permission,
                view,
                false,
                &timestamps.projected(&[&index.to_string()]),
                false,
                expires_at_ms,
            )?;
        }
        Ok(())
    }

    fn emit_permission(
        &mut self,
        permission: &Value,
        view: &mut BaselineBuilder,
        generated: bool,
        expires_at_ms: Option<f64>,
    ) -> Result<()> {
        self.emit_typed_permission_origin(
            permission,
            view,
            generated,
            &TimestampPaths::default(),
            false,
            expires_at_ms,
        )
    }

    fn emit_typed_permission_origin(
        &mut self,
        permission: &Value,
        view: &mut BaselineBuilder,
        generated: bool,
        timestamps: &TimestampPaths,
        unknown_default: bool,
        expires_at_ms: Option<f64>,
    ) -> Result<()> {
        if timestamps.value_at(&[]).is_some() {
            return Err(invalid("permission must be a mapping"));
        }
        let raw = object(permission, "permission")?;
        if view.extract_simple(raw, timestamps)? {
            source::validate_permission_timestamps(timestamps, true)?;
            if timestamps.value_at(&["action"]).is_some()
                || timestamps.value_at(&["effect"]).is_some()
            {
                return Ok(());
            }
            return self.evaluation.push_permission(
                permission,
                generated,
                true,
                unknown_default,
                expires_at_ms,
            );
        }
        source::validate_permission_timestamps(timestamps, false)?;
        let permission = baseline::permission(permission)?;
        view.push(permission.clone(), generated);
        self.evaluation.push_permission(
            &permission,
            generated,
            false,
            unknown_default,
            expires_at_ms,
        )
    }

    fn task_evaluation(&self) -> Option<&Evaluation> {
        self.task.as_ref().map(|task| &task.evaluation)
    }

    pub fn evaluate(
        &self,
        request: NetworkRequest<'_>,
        now_ms: f64,
        consume: bool,
    ) -> Result<Decision> {
        self.evaluate_for_run(request, now_ms, consume, None)
    }

    pub(crate) fn evaluate_for_run(
        &self,
        request: NetworkRequest<'_>,
        now_ms: f64,
        consume: bool,
        run: Option<&crate::host_runs::AgentRun>,
    ) -> Result<Decision> {
        let unavailable = self
            .list_files
            .iter()
            .find(|(_, list)| {
                list.applies(request.agent, now_ms)
                    && list
                        .managed
                        .as_ref()
                        .is_some_and(|feed| feed.unavailable(now_ms))
            })
            .map(|(name, _)| name.as_str());
        let canonical_host = self
            .list_files
            .values()
            .filter(|list| list.applies(request.agent, now_ms))
            .filter_map(|list| list.managed.as_ref())
            .find_map(|feed| feed.canonical_member(request.host));
        let request = NetworkRequest {
            host: canonical_host.as_deref().unwrap_or(request.host),
            ..request
        };
        self.evaluation.evaluate_with(
            request,
            now_ms,
            consume,
            self.task_evaluation(),
            unavailable,
            |request| {
                run.is_some_and(|run| self.delegated_network(run, request))
                    || self.standing_work_network(request)
            },
        )
    }

    pub fn evaluate_credential(
        &self,
        request: CredentialRequest<'_>,
        now_ms: f64,
    ) -> Result<Decision> {
        self.evaluate_credential_for_run(request, now_ms, false, None, None)
    }
    pub(crate) fn evaluate_credential_for_run(
        &self,
        request: CredentialRequest<'_>,
        now_ms: f64,
        recognized_credential: bool,
        agent: Option<&str>,
        run: Option<&crate::host_runs::AgentRun>,
    ) -> Result<Decision> {
        let effective_agent = agent.or_else(|| run.map(|r| r.agent.as_str()));
        self.evaluation.evaluate_credential_with(
            request,
            now_ms,
            self.task_evaluation(),
            recognized_credential,
            effective_agent,
            || {
                run.is_some_and(|run| self.delegated_credential(run, request))
                    || self.standing_credential(effective_agent, request)
            },
        )
    }
    pub fn evaluate_risky_route(&self, request: RiskyRouteRequest<'_>) -> Decision {
        self.evaluation
            .evaluate_risky_route(request, self.task_evaluation(), current_time_ms())
    }
    pub fn evaluate_gateway_request(&self, request: GatewayRequest<'_>) -> Decision {
        self.evaluation
            .evaluate_gateway_request(request, self.task_evaluation(), current_time_ms())
    }
    pub(crate) fn gateway_path_patterns(&self, request: GatewayRequest<'_>) -> (Vec<String>, bool) {
        self.evaluation
            .gateway_path_patterns(request, self.task_evaluation())
    }
    pub(crate) fn risk_path_patterns(&self) -> Vec<String> {
        self.evaluation.risk_path_patterns(self.task_evaluation())
    }
    pub fn network_guard_enabled(&self, request: NetworkRequest<'_>) -> bool {
        self.is_addon_enabled(Addon::NetworkGuard, Some(request.host), request.agent)
    }
    pub fn is_addon_enabled(
        &self,
        addon: Addon,
        domain: Option<&str>,
        client: Option<&str>,
    ) -> bool {
        self.evaluation.is_addon_enabled(
            addon,
            domain,
            client,
            self.task_evaluation(),
            current_time_ms(),
        )
    }
    pub fn reset_budgets(
        &self,
        resource: Option<&Value>,
    ) -> std::result::Result<(), BudgetResetError> {
        self.evaluation.reset_budgets(resource)
    }
    pub fn budget_stats(&self, now_ms: f64) -> std::result::Result<Value, BudgetStatsError> {
        self.evaluation.budget_stats(
            now_ms,
            self.task_evaluation(),
            self.baseline
                .as_ref()
                .map(|baseline| baseline.value["budgets"].clone())
                .unwrap_or_else(|| Value::Object(Map::new())),
        )
    }
}

fn prune_parsed_document(
    parsed: &mut ParsedPolicy,
    now_ms: f64,
) -> Result<Vec<(Option<String>, String)>> {
    let expired = prune_document(&mut parsed.document, now_ms)?;
    parsed.timestamps.retain_document(&parsed.document);
    Ok(expired)
}

fn merge_parsed_defaults(authored: ParsedPolicy, defaults: ParsedPolicy) -> Result<ParsedPolicy> {
    let (document, timestamps) = authored.into_parts();
    let authored = YamlNode {
        value: Value::Object(document),
        timestamps,
    };
    let (document, timestamps) = defaults.into_parts();
    let defaults = YamlNode {
        value: Value::Object(document),
        timestamps,
    };
    let node = safeyolo_python_json::document::merge_policy_defaults(authored, defaults)?;
    let Value::Object(document) = node.value else {
        unreachable!("finished mapping")
    };
    Ok(ParsedPolicy {
        document,
        timestamps: node.timestamps,
    })
}

fn prune_document(
    document: &mut Map<String, Value>,
    now_ms: f64,
) -> Result<Vec<(Option<String>, String)>> {
    let expired = expired_host_entries(&Value::Object(document.clone()), now_ms)?;
    for (agent, host) in &expired {
        let hosts = match agent {
            Some(agent) => document
                .get_mut("agents")
                .and_then(|agents| agents.get_mut(agent))
                .and_then(|agent| agent.get_mut("hosts")),
            None => document.get_mut("hosts"),
        };
        if let Some(hosts) = hosts.and_then(Value::as_object_mut) {
            hosts.shift_remove(host);
        }
    }
    Ok(expired)
}

/// String lists are local filenames, including URL-looking strings. Managed
/// references read accepted host snapshots; compilation never fetches a feed.
fn expand_lists(
    document: &mut Map<String, Value>,
    base_dir: Option<&Path>,
    timestamps: &mut TimestampPaths,
    captured: Option<&IndexMap<String, HostList>>,
) -> Result<ExpandedHostLists> {
    let mut loaded = ExpandedHostLists::default();
    let Some(lists) = document
        .get("lists")
        .and_then(Value::as_object)
        .filter(|lists| !lists.is_empty())
        .cloned()
    else {
        return Ok(loaded);
    };
    if let Some(hosts) = document.get_mut("hosts").and_then(Value::as_object_mut) {
        expand_host_lists(
            hosts,
            &lists,
            base_dir,
            timestamps,
            None,
            &mut loaded,
            captured,
        )?;
    }
    if let Some(agents) = document.get_mut("agents").and_then(Value::as_object_mut) {
        for (agent, settings) in agents {
            if let Some(hosts) = settings.get_mut("hosts").and_then(Value::as_object_mut) {
                expand_host_lists(
                    hosts,
                    &lists,
                    base_dir,
                    timestamps,
                    Some(agent),
                    &mut loaded,
                    captured,
                )?;
            }
        }
    }
    Ok(loaded)
}

fn expand_host_lists(
    hosts: &mut Map<String, Value>,
    lists: &Map<String, Value>,
    base_dir: Option<&Path>,
    timestamps: &mut TimestampPaths,
    agent: Option<&str>,
    loaded: &mut ExpandedHostLists,
    captured: Option<&IndexMap<String, HostList>>,
) -> Result<()> {
    let host_prefix = agent.map_or_else(|| vec!["hosts"], |agent| vec!["agents", agent, "hosts"]);
    let references: Vec<_> = hosts
        .iter()
        .filter_map(|(host, config)| {
            host.strip_prefix('$')
                .map(|name| (host.clone(), name.to_owned(), config.clone()))
        })
        .collect();
    if !references.is_empty() && base_dir.is_none() {
        return Err(unsupported("host lists require file-backed policy loading"));
    }
    for (_, name, _) in &references {
        if !lists.contains_key(name) || timestamps.key_at(&["lists", name]).is_some() {
            return Err(invalid(format!("undefined list reference ${name}")));
        }
    }
    let mut preceding_deadlines: std::collections::HashMap<String, Option<f64>> = hosts
        .iter()
        .filter(|(pattern, _)| !pattern.starts_with('$'))
        .map(|(pattern, config)| (pattern.clone(), host_expiry_ms(config)))
        .collect();
    for (host, name, config) in references {
        if timestamps.value_at(&["lists", &name]).is_some() {
            return Err(invalid("list path must be a string"));
        }
        let (path, source, managed, members) = if let Some(previous) = loaded
            .files
            .get(&name)
            .or_else(|| captured.and_then(|lists| lists.get(&name)))
        {
            (
                previous.path.clone(),
                previous.source.clone(),
                previous.managed.clone(),
                previous.hosts.clone(),
            )
        } else if captured.is_some() {
            return Err(invalid("captured list entries unavailable"));
        } else if let Some(fields) = lists[&name].as_object() {
            if fields.len() != 1 {
                return Err(invalid("managed lists require only feed = 'SOURCE'"));
            }
            let feed = fields
                .get("feed")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid("managed lists require feed = 'SOURCE'"))?;
            let root = base_dir
                .ok_or_else(|| unsupported("managed lists require file-backed policy loading"))?;
            let managed = crate::policy_feeds::load_list(root, feed)
                .map_err(|error| invalid(error.to_string()))?;
            let source = zeroize::Zeroizing::new(
                serde_json::to_string(&managed.snapshot)
                    .map_err(|_| invalid("cannot retain managed list snapshot"))?,
            );
            let path = crate::policy_feeds::snapshot_path(root, feed)
                .map_err(|error| invalid(error.to_string()))?;
            let members = managed
                .snapshot
                .as_ref()
                .map(|snapshot| snapshot.entries.clone())
                .unwrap_or_default();
            (path, source, Some(managed), members)
        } else {
            let path = Path::new(string(&lists[&name], "list path")?);
            let path = if path.is_absolute() {
                path.to_owned()
            } else {
                base_dir
                    .ok_or_else(|| {
                        unsupported("relative host lists require file-backed policy loading")
                    })?
                    .join(path)
            };
            let source =
                zeroize::Zeroizing::new(std::fs::read_to_string(&path).map_err(|error| {
                    PolicyError {
                        kind: ErrorKind::Read,
                        message: format!(
                            "failed to read list {} referenced by ${name}: {error}",
                            path.display()
                        ),
                    }
                })?);
            let members = local_list_members(&source);
            (path, source, None, members)
        };
        let config = if config.is_null() {
            Value::Object(Map::new())
        } else {
            object(&config, "list host configuration")?;
            config
        };
        hosts.shift_remove(&host);
        let mut reference_path = host_prefix.clone();
        reference_path.push(&host);
        let inherited_timestamps = timestamps.projected(&reference_path);
        timestamps.remove_under(&reference_path);
        for entry in &members {
            let apex = managed
                .as_ref()
                .filter(|list| {
                    list.snapshot.as_ref().is_some_and(|snapshot| {
                        matches!(snapshot.scope, crate::policy_feeds::Scope::DomainSuffix)
                    })
                })
                .and_then(|_| entry.strip_prefix("*."));
            // Native network rules use glob matching. A suffix feed includes
            // the apex explicitly as well as descendants; local file syntax
            // keeps its existing interpretation.
            for pattern in [Some(entry.as_str()), apex].into_iter().flatten() {
                let mut path = host_prefix.clone();
                path.push(pattern);
                match preceding_deadlines.get(pattern).copied() {
                    Some(Some(start)) => {
                        let deadline = host_expiry_ms(&config);
                        if deadline.is_none_or(|end| end > start) {
                            loaded.deferred.push(DeferredListHost {
                                pattern: pattern.to_owned(),
                                agent: agent.map(str::to_owned),
                                config: config.clone(),
                                timestamps: inherited_timestamps.copy_under(&[], &[pattern]),
                                active_from_ms: start,
                            });
                        }
                        preceding_deadlines
                            .insert(pattern.into(), deadline.map(|end| end.max(start)));
                    }
                    Some(None) => {}
                    None => {
                        timestamps.extend(inherited_timestamps.copy_under(&[], &path));
                        hosts.insert(pattern.to_owned(), config.clone());
                        preceding_deadlines.insert(pattern.into(), host_expiry_ms(&config));
                    }
                }
            }
        }
        if let Some(previous) = loaded.files.get_mut(&name) {
            previous
                .references
                .push((agent.map(str::to_owned), host_expiry_ms(&config)));
            if let (Some(agents), Some(agent)) = (&mut previous.agents, agent) {
                if !agents.iter().any(|name| name == agent) {
                    agents.push(agent.into());
                }
            } else if agent.is_none() {
                previous.agents = None;
            }
        } else {
            loaded.files.insert(
                name,
                HostList {
                    path,
                    source,
                    hosts: members,
                    managed,
                    agents: agent.map(|agent| vec![agent.into()]),
                    references: vec![(agent.map(str::to_owned), host_expiry_ms(&config))],
                },
            );
        }
    }
    Ok(())
}

fn local_list_members(source: &str) -> Vec<String> {
    let mut members = Vec::new();
    for line in source.split([
        '\n', '\r', '\u{b}', '\u{c}', '\u{1c}', '\u{1d}', '\u{1e}', '\u{85}', '\u{2028}',
        '\u{2029}',
    ]) {
        let mut entry = line.trim_matches(python_whitespace);
        if entry.is_empty() || entry.starts_with('#') {
            continue;
        }
        let parts: Vec<_> = entry
            .split(python_whitespace)
            .filter(|part| !part.is_empty())
            .collect();
        if parts.len() >= 2
            && (matches!(parts[0], "0.0.0.0" | "127.0.0.1" | "255.255.255.255")
                || parts[0].starts_with([':', 'f']))
        {
            entry = parts[1];
        }
        if matches!(
            entry,
            "0.0.0.0"
                | "127.0.0.1"
                | "localhost"
                | "localhost.localdomain"
                | "local"
                | "broadcasthost"
        ) || !entry.contains('.')
        {
            continue;
        }
        members.push(entry.to_owned());
    }
    members
}

pub use safeyolo_inspection::text::python_whitespace;

pub fn current_time_ms() -> f64 {
    time::OffsetDateTime::now_utc().unix_timestamp_nanos() as f64 / 1_000_000.0
}

pub(crate) type ExpiredHosts = Vec<(Option<String>, String)>;

fn host_expiry_ms(config: &Value) -> Option<f64> {
    config
        .get("expires")?
        .as_str()
        .and_then(parse_expiry)
        .map(|expiry| expiry.unix_timestamp_nanos() as f64 / 1_000_000.0)
}

pub(crate) fn expired_host_entries(document: &Value, now_ms: f64) -> Result<ExpiredHosts> {
    if !now_ms.is_finite() {
        return Err(invalid("expiry timestamp must be finite"));
    }
    let mut expired = Vec::new();
    let mut scan = |hosts: Option<&Value>, agent: Option<&str>| {
        if let Some(hosts) = hosts.and_then(Value::as_object) {
            for (host, config) in hosts {
                let Some(value) = config.get("expires").filter(|value| !value.is_null()) else {
                    continue;
                };
                let expiry = value.as_str().and_then(parse_expiry);
                match expiry {
                    Some(expiry)
                        if expiry.unix_timestamp_nanos() as f64 / 1_000_000.0 <= now_ms =>
                    {
                        expired.push((agent.map(str::to_owned), host.clone()))
                    }
                    Some(_) => {}
                    None => eprintln!(
                        "policy host {host:?} has an invalid expires value; keeping the entry"
                    ),
                }
            }
        }
    };
    scan(document.get("hosts"), None);
    if let Some(agents) = document.get("agents").and_then(Value::as_object) {
        for (agent, config) in agents {
            scan(config.get("hosts"), Some(agent));
        }
    }
    Ok(expired)
}

pub use safeyolo_python_json::temporal::{expiry_has_offset, parse_expiry};

/// Resolve typed TOML datetimes before converting to JSON. An authored table
/// resembling serde's private datetime marker must remain an invalid expiry.
#[doc(hidden)]
pub use safeyolo_python_json::document::LargeIntegerContext;
pub fn parse_toml_document(source: &str) -> Result<Value> {
    Ok(safeyolo_python_json::document::parse_toml_document(source)?)
}
#[doc(hidden)]
pub fn parse_toml_with_timestamps(source: &str) -> Result<(Value, TimestampPaths)> {
    Ok(safeyolo_python_json::document::parse_toml_with_timestamps(
        source,
    )?)
}
pub(crate) fn parse_toml_document_with_context(
    source: &str,
    context: &LargeIntegerContext,
) -> Result<Value> {
    Ok(safeyolo_python_json::document::parse_toml_document_with_context(source, context)?)
}
pub fn parse_toml_for_edit(source: &str) -> Result<(toml_edit::DocumentMut, LargeIntegerContext)> {
    Ok(safeyolo_python_json::document::parse_toml_for_edit(source)?)
}
pub(crate) use safeyolo_python_json::document::large_integer_marker_value;
pub use safeyolo_python_json::document::restore_large_toml_integers;

pub(crate) fn deserialize_json_value<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Value, D::Error> {
    let raw = Box::<serde_json::value::RawValue>::deserialize(deserializer)?;
    parse_json(raw.get(), true).map_err(serde::de::Error::custom)
}
pub use safeyolo_python_json::document::parse_json;
use safeyolo_python_json::document::{YamlNode, parse_yaml_node_with_keys};

pub(crate) fn parse_yaml(source: &str) -> Result<Value> {
    safeyolo_python_json::document::parse_yaml(source).map_err(Into::into)
}

pub(crate) fn parse_document(source: &str, format: Format) -> Result<Map<String, Value>> {
    let value: Value = match format {
        Format::Json => parse_json(source, false).map_err(|error| invalid(error.to_string()))?,
        Format::Yaml => parse_yaml(source)?,
        Format::Toml => parse_toml_document(source)?,
    };
    let mut document = if value.is_null() && matches!(format, Format::Yaml) {
        Map::new()
    } else {
        object(&value, "policy document")?.clone()
    };
    if matches!(format, Format::Toml) {
        document = normalize_toml(document, &mut TimestampPaths::default())?;
    }
    Ok(document)
}

fn parse_policy_document(source: &str, format: Format) -> Result<ParsedPolicy> {
    parse_policy_document_staged(source, format).map_err(|error| error.error)
}

fn parse_policy_document_staged(
    source: &str,
    format: Format,
) -> std::result::Result<ParsedPolicy, PolicyLoadError> {
    let decode_error = |error| load_error(PolicyLoadStage::Decode(format), error);
    let (value, mut timestamps) = decode_policy_value(source, format).map_err(decode_error)?;
    if timestamps.value_at(&[]).is_some() {
        return Err(load_error(
            PolicyLoadStage::Document,
            invalid("policy document must be a mapping"),
        ));
    }
    let mut document = if value.is_null() && matches!(format, Format::Yaml) {
        Map::new()
    } else if let Value::Object(document) = value {
        document
    } else {
        let stage = if value.is_null() && matches!(format, Format::Json) {
            PolicyLoadStage::JsonNull
        } else {
            PolicyLoadStage::Document
        };
        return Err(load_error(
            stage,
            invalid("policy document must be a mapping"),
        ));
    };
    if matches!(format, Format::Toml) {
        // Source load_as_internal includes TOML normalization inside _load_file.
        document = normalize_toml(document, &mut timestamps).map_err(decode_error)?;
    }
    Ok(ParsedPolicy {
        document,
        timestamps,
    })
}

// Share the existing format decoders with raw-baseline watch observation. Root
// mapping admission and TOML transforms remain at their existing call sites.
fn decode_policy_value(source: &str, format: Format) -> Result<(Value, TimestampPaths)> {
    match format {
        Format::Yaml => {
            let node = parse_yaml_node_with_keys(source, true)?;
            Ok((node.value, node.timestamps))
        }
        Format::Toml => parse_toml_with_timestamps(source),
        Format::Json => Ok((
            parse_json(source, false).map_err(|error| invalid(error.to_string()))?,
            TimestampPaths::default(),
        )),
    }
}

fn normalize_toml(
    mut source: Map<String, Value>,
    timestamps: &mut TimestampPaths,
) -> Result<Map<String, Value>> {
    for (alias, internal) in [("budget", "global_budget"), ("credential", "credentials")] {
        if source.contains_key(alias) && source.contains_key(internal) {
            return Err(invalid(format!(
                "{alias} and {internal} are the same field"
            )));
        }
    }
    if source.contains_key("risk")
        && source
            .get("gateway")
            .and_then(Value::as_object)
            .is_some_and(|gateway| gateway.contains_key("risk_appetite"))
    {
        return Err(invalid("risk and gateway.risk_appetite are the same field"));
    }
    for field in ["hosts", "credential", "agents"] {
        if let Some(value) = source.get(field) {
            object(value, field)?;
        }
    }
    if source.get("risk").is_some_and(|value| !value.is_array()) {
        return Err(invalid("risk must be an array"));
    }
    let mut output = Map::new();
    let metadata: Map<String, Value> = ["version", "description"]
        .into_iter()
        .filter_map(|key| source.get(key).map(|value| (key.into(), value.clone())))
        .collect();
    if !metadata.is_empty() {
        timestamps.remove_under(&["metadata"]);
        for key in ["version", "description"] {
            timestamps.move_under(&[key], &["metadata", key]);
        }
        output.insert("metadata".into(), Value::Object(metadata));
    }
    if let Some(value) = source.shift_remove("budget") {
        timestamps.move_under(&["budget"], &["global_budget"]);
        output.insert("global_budget".into(), value);
    }
    if let Some(mut hosts) = source.shift_remove("hosts") {
        normalize_hosts(&mut hosts, timestamps, &["hosts"])?;
        output.insert("hosts".into(), hosts);
    }
    if let Some(credentials) = source.shift_remove("credential") {
        timestamps.move_under(&["credential"], &["credentials"]);
        let credentials = object(&credentials, "credential")?
            .iter()
            .map(|(name, config)| {
                let value = if let Some(config) = config.as_object() {
                    let mut renamed = Map::new();
                    let original = timestamps.projected(&["credentials", name]);
                    timestamps.remove_under(&["credentials", name]);
                    for (key, value) in config {
                        let target = if key == "match" { "patterns" } else { key };
                        timestamps.remove_under(&["credentials", name, target]);
                        timestamps
                            .extend(original.copy_under(&[key], &["credentials", name, target]));
                        renamed.insert(
                            if key == "match" {
                                "patterns".into()
                            } else {
                                key.clone()
                            },
                            value.clone(),
                        );
                    }
                    Value::Object(renamed)
                } else {
                    config.clone()
                };
                (name.clone(), value)
            })
            .collect();
        output.insert("credentials".into(), Value::Object(credentials));
    }
    if let Some(risk) = source.shift_remove("risk") {
        timestamps.move_under(&["risk"], &["gateway", "risk_appetite"]);
        let mut gateway = source
            .get("gateway")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        gateway.insert("risk_appetite".into(), risk);
        output.insert("gateway".into(), Value::Object(gateway));
    }
    for (key, value) in source {
        if matches!(key.as_str(), "version" | "description") {
            continue;
        }
        output.entry(key).or_insert(value);
    }
    if output.contains_key("service_endpoints") {
        output
            .entry("hosts")
            .or_insert_with(|| Value::Object(Map::new()));
    }
    if let Some(agents) = output.get_mut("agents").and_then(Value::as_object_mut) {
        for (agent, config) in agents.iter_mut() {
            if let Some(hosts) = config.get_mut("hosts") {
                normalize_hosts(hosts, timestamps, &["agents", agent, "hosts"])?;
            }
        }
    }
    Ok(output)
}

fn normalize_hosts(
    hosts: &mut Value,
    timestamps: &mut TimestampPaths,
    prefix: &[&str],
) -> Result<()> {
    for (host, config) in hosts
        .as_object_mut()
        .ok_or_else(|| invalid("hosts must be a table"))?
        .iter_mut()
    {
        if let Some(fields) = config.as_object_mut() {
            // Preserve source-order assignment when both aliases exist, as normalize() does.
            let source = std::mem::take(fields);
            let mut base = prefix.to_vec();
            base.push(host);
            let original = timestamps.projected(&base);
            timestamps.remove_under(&base);
            for (key, value) in source {
                let normalized = match key.as_str() {
                    "rate" => "rate_limit",
                    "allow" => "credentials",
                    "unknown_creds" => "unknown_credentials",
                    _ => &key,
                };
                let mut target = base.clone();
                target.push(normalized);
                timestamps.remove_under(&target);
                timestamps.extend(original.copy_under(&[&key], &target));
                fields.insert(
                    match key.as_str() {
                        "rate" => "rate_limit".into(),
                        "allow" => "credentials".into(),
                        "unknown_creds" => "unknown_credentials".into(),
                        _ => key,
                    },
                    value,
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod yaml_tests {
    use super::*;

    #[test]
    fn toml_large_integer_adapter_preserves_exact_values_and_other_scalars() {
        let source = concat!(
            "quoted = \"18446744073709551617\"\n",
            "marker = \"__safeyolo_large_toml_integer__:18446744073709551617\"\n",
            "float = 1.25e2\n",
            "date = 2024-01-01T00:00:00Z\n",
            "integer = 18446744073709551617\n",
            "underscored = +9_223_372_036_854_775_808\n",
            "nested = { value = 9223372036854775808 }\n",
        );
        let parsed = parse_toml_document(source).unwrap();
        assert_eq!(parsed["quoted"], "18446744073709551617");
        assert_eq!(
            parsed["marker"],
            "__safeyolo_large_toml_integer__:18446744073709551617"
        );
        assert_eq!(parsed["float"].as_f64(), Some(125.0));
        assert_eq!(
            parsed["date"]["$__toml_private_datetime"],
            "2024-01-01T00:00:00Z"
        );
        assert_eq!(
            parsed["integer"].as_number().unwrap().to_string(),
            "18446744073709551617"
        );
        assert_eq!(
            parsed["nested"]["value"].as_number().unwrap().to_string(),
            "9223372036854775808"
        );
        assert_eq!(
            parsed["underscored"].as_number().unwrap().to_string(),
            "9223372036854775808"
        );
        let (editable, context) = parse_toml_for_edit(source).unwrap();
        let restored = restore_large_toml_integers(&editable.to_string(), &context);
        assert!(restored.contains("integer = 18446744073709551617"));
        assert!(restored.contains("value = 9223372036854775808"));
        assert!(restored.contains("quoted = \"18446744073709551617\""));
        assert!(restored.contains("underscored = +9_223_372_036_854_775_808"));
        assert!(parse_toml_document("number = 09223372036854775808\n").is_err());
        assert!(parse_toml_document("number = 9__223372036854775808\n").is_err());
        let invalid_integer = parse_toml_document("number = 1_\n").unwrap_err();
        assert_eq!(invalid_integer.message, "invalid TOML integer literal: 1_");
        for signed_radix in [
            "+0x8000000000000000",
            "+0o1000000000000000000000",
            "+0b1000000000000000000000000000000000000000000000000000000000000000",
            "-0x8000000000000000",
        ] {
            assert!(
                parse_toml_document(&format!("number = {signed_radix}\n")).is_err(),
                "{signed_radix}"
            );
        }
        for special_float in ["+inf", "-inf", "+nan", "-nan"] {
            let special_source = format!("number = {special_float}\n");
            let (special_document, special_context) = parse_toml_for_edit(&special_source).unwrap();
            assert_eq!(
                restore_large_toml_integers(&special_document.to_string(), &special_context),
                special_source
            );
            assert_eq!(
                parse_toml_document(&special_source).unwrap_err().kind,
                ErrorKind::Unsupported,
                "{special_float} must reach TOML float handling"
            );
        }
        let radix_source = concat!(
            "hex = 0x8000000000000000\n",
            "octal = 0o1000000000000000000000\n",
            "binary = 0b1000000000000000000000000000000000000000000000000000000000000000\n",
        );
        let radix_values = parse_toml_document(radix_source).unwrap();
        for key in ["hex", "octal", "binary"] {
            assert_eq!(
                radix_values[key].as_number().unwrap().to_string(),
                "9223372036854775808"
            );
        }
        let (radix_document, radix_context) = parse_toml_for_edit(radix_source).unwrap();
        assert_eq!(
            restore_large_toml_integers(&radix_document.to_string(), &radix_context),
            radix_source
        );
        let multiline = concat!("values = [\n", "  [18446744073709551617],\n", "]\n",);
        let multiline_values = parse_toml_document(multiline).unwrap();
        assert_eq!(
            multiline_values["values"][0][0]
                .as_number()
                .unwrap()
                .to_string(),
            "18446744073709551617"
        );
        let escaped_triple = "text = \"\"\"before \\\"\"\" 18446744073709551617 after\"\"\"\n";
        let escaped_value = parse_toml_document(escaped_triple).unwrap();
        assert_eq!(
            escaped_value["text"],
            "before \"\"\" 18446744073709551617 after"
        );
        let (escaped_document, escaped_context) = parse_toml_for_edit(escaped_triple).unwrap();
        assert_eq!(
            restore_large_toml_integers(&escaped_document.to_string(), &escaped_context),
            escaped_triple
        );
        let table_key = "[9223372036854775808]\nvalue = 1\n";
        assert_eq!(
            parse_toml_document(table_key).unwrap()["9223372036854775808"]["value"],
            1
        );
    }

    #[test]
    fn authored_private_number_objects_remain_objects_in_every_format() {
        for (format, source) in [
            (
                Format::Json,
                r#"{"budgets":{"network:request":{"$serde_json::private::Number":"1"}},"permissions":[{"action":"network:request","resource":"*","effect":"allow"}]}"#,
            ),
            (
                Format::Toml,
                "budget={'$serde_json::private::Number'='1'}\n[hosts]\n'*'={egress='allow'}",
            ),
            (
                Format::Yaml,
                "global_budget: {'$serde_json::private::Number': '1'}\nhosts:\n  '*': {egress: allow}",
            ),
        ] {
            assert_eq!(
                Policy::parse(source, format).unwrap_err().kind,
                ErrorKind::Invalid,
                "{source}"
            );
        }
        for value in [
            parse_json(
                r#"{"nested":{"$serde_json::private::Number":"1"},"number":18446744073709551616}"#,
                false,
            )
            .unwrap(),
            parse_toml_document("nested={'$serde_json::private::Number'='1'}\nnumber=1").unwrap(),
            parse_yaml("nested: {'$serde_json::private::Number': '1'}\nnumber: 1").unwrap(),
        ] {
            assert!(value["nested"].is_object());
            assert_eq!(
                value["nested"]["$serde_json::private::Number"].as_str(),
                Some("1")
            );
        }
        assert_eq!(
            parse_json("18446744073709551616", false)
                .unwrap()
                .as_number()
                .unwrap()
                .to_string(),
            "18446744073709551616"
        );
        assert_eq!(
            parse_json(r#"{"x":1,"x":2}"#, false).unwrap()["x"].as_u64(),
            Some(2)
        );
        assert!(parse_json(r#"{"x":1,"x":2}"#, true).is_err());
    }
}

#[cfg(test)]
mod load_tests;

#[cfg(test)]
mod task_activation_tests {
    use super::*;

    fn request(host: &str) -> NetworkRequest<'_> {
        NetworkRequest {
            agent: None,
            host,
            port: Some(443),
            method: "GET",
            path: "/",
        }
    }

    #[test]
    fn activation_replacement_and_clear_share_enforcement_config_and_hash() {
        let baseline = Policy::parse(
            r#"{"permissions":[{"action":"network:request","resource":"*","effect":"allow"}]}"#,
            Format::Json,
        )
        .unwrap();
        let first = serde_json::json!({
            "permissions":[{"action":"network:request","resource":"target.invalid/*","effect":"deny"}]
        });
        let replacement = serde_json::json!({
            "permissions":[{"action":"network:request","resource":"other.invalid/*","effect":"deny"}]
        });
        let active = baseline.with_task_document(&first).unwrap();
        assert_eq!(
            active
                .evaluate(request("target.invalid"), 0., false)
                .unwrap()
                .effect,
            Effect::Deny
        );
        let first_config = active.sensor_config().unwrap();
        assert_eq!(first_config["policy_hash"], active.policy_hash());
        assert_ne!(active.policy_hash(), baseline.policy_hash());

        let replaced = active.with_task_document(&replacement).unwrap();
        assert_eq!(
            replaced
                .evaluate(request("target.invalid"), 0., false)
                .unwrap()
                .effect,
            Effect::Allow
        );
        assert_eq!(
            replaced
                .evaluate(request("other.invalid"), 0., false)
                .unwrap()
                .effect,
            Effect::Deny
        );
        let replaced_config = replaced.sensor_config().unwrap();
        assert_eq!(replaced_config["policy_hash"], replaced.policy_hash());
        assert_ne!(replaced.policy_hash(), active.policy_hash());

        let cleared = replaced.without_task();
        assert_eq!(cleared.policy_hash(), baseline.policy_hash());
        assert_eq!(
            cleared.sensor_config().unwrap()["policy_hash"],
            cleared.policy_hash()
        );
        assert_eq!(
            cleared
                .evaluate(request("target.invalid"), 0., false)
                .unwrap()
                .effect,
            Effect::Allow
        );
        assert!(
            active
                .with_task_document(&serde_json::json!({"permissions":false}))
                .is_err()
        );
        assert_eq!(active.policy_hash(), first_config["policy_hash"]);
    }
}

impl safeyolo_circuits::CircuitPolicy for Policy {
    fn circuit_settings(&self) -> safeyolo_circuits::CircuitSettings<'_> {
        self.circuit_settings()
    }
}

#[cfg(test)]
mod host_rule_expiry_tests {
    use super::*;

    #[test]
    fn host_rule_expiry_restores_shadowed_lists_in_loaded_and_retained_policy() {
        let boundary = 1_893_456_000_000.;
        for pattern in ["api.invalid", "*.invalid"] {
            for scope in ["hosts", "agents.alice.hosts"] {
                for list_winner in [false, true] {
                    for (temporary, permanent) in [("allow", "deny"), ("deny", "allow")] {
                        let root = tempfile::tempdir().unwrap();
                        let path = root.path().join("policy.toml");
                        let list = root.path().join("members.txt");
                        std::fs::write(&list, format!("{pattern}\n")).unwrap();
                        let winner = if list_winner { "$temporary" } else { pattern };
                        let scope_header = if scope == "hosts" {
                            String::new()
                        } else {
                            format!("[{scope}]\n")
                        };
                        let source = format!(
                            r#"[lists]
temporary='members.txt'
permanent='members.txt'
[hosts]
'*'={{egress='{temporary}'}}
{scope_header}'{winner}'={{egress='{temporary}',expires=2030-01-01T00:00:00Z}}
'$permanent'={{egress='{permanent}'}}
"#
                        );
                        std::fs::write(&path, &source).unwrap();
                        let policy =
                            Policy::native_source(&source, &path, None, boundary - 1.).unwrap();
                        let expired_at_load =
                            Policy::native_source(&source, &path, None, boundary).unwrap();
                        let run = crate::host_runs::AgentRun {
                            agent: "alice".into(),
                            agent_id: "ag-fixture".into(),
                            run_id: "11111111111111111111111111111111".into(),
                        };
                        let captured = policy
                            .full_snapshot(&source, &path, "sy-fixture", &run)
                            .unwrap();
                        std::fs::remove_file(&path).unwrap();
                        std::fs::remove_file(&list).unwrap();
                        for now in [boundary - 1., boundary, boundary + 1.] {
                            let request = NetworkRequest {
                                agent: Some("alice"),
                                host: "api.invalid",
                                port: Some(443),
                                method: "GET",
                                path: "/",
                            };
                            let expected = if now < boundary { temporary } else { permanent };
                            let live = policy.evaluate(request, now, false).unwrap();
                            assert_eq!(
                                live.effect,
                                if expected == "allow" {
                                    Effect::Allow
                                } else {
                                    Effect::Deny
                                },
                                "{pattern}, {scope}, list_winner={list_winner}, {temporary} at {now}"
                            );
                            let (preview, _) =
                                captured.compile_assessment(&source, None, now).unwrap();
                            assert_eq!(
                                preview.unwrap().evaluate(request, now, false).unwrap(),
                                live
                            );
                            if now >= boundary {
                                assert_eq!(
                                    expired_at_load.evaluate(request, now, false).unwrap(),
                                    live
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn host_rule_expiry_preserves_list_order_and_skips_already_expired_fallbacks() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("policy.toml");
        let list = root.path().join("members.txt");
        std::fs::write(&list, "api.invalid\n").unwrap();
        let source = r#"[lists]
first='members.txt'
second='members.txt'
last='members.txt'
[hosts]
'*'={egress='allow',rules=[{action='credential:use',resource='*',effect='deny'}]}
'api.invalid'={egress='allow',expires=2030-01-01T00:00:00Z}
'$first'={egress='deny',exceptions=['credentials'],rules=[{action='credential:use',resource='api.invalid/*',effect='allow',condition={credential=['fixture:*']}}],expires=2030-01-01T00:01:00Z}
'$second'={egress='allow',expires=2030-01-01T00:00:30Z}
'$last'={egress='prompt'}
"#;
        std::fs::write(&path, source).unwrap();
        let boundary = 1_893_456_000_000.;
        let policy = Policy::native_source(source, &path, None, boundary - 1.).unwrap();
        let run = crate::host_runs::AgentRun {
            agent: "alice".into(),
            agent_id: "ag-fixture".into(),
            run_id: "11111111111111111111111111111111".into(),
        };
        let captured = policy
            .full_snapshot(source, &path, "sy-fixture", &run)
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_file(&list).unwrap();
        for (now, expected) in [
            (boundary - 1., Effect::Allow),
            (boundary, Effect::Deny),
            (boundary + 30_000., Effect::Deny),
            (boundary + 59_999., Effect::Deny),
            (boundary + 60_000., Effect::Prompt),
            (boundary + 60_001., Effect::Prompt),
        ] {
            let (preview, _) = captured.compile_assessment(source, None, now).unwrap();
            for current in [&policy, &preview.unwrap()] {
                assert_eq!(
                    current
                        .evaluate(
                            NetworkRequest {
                                agent: Some("alice"),
                                host: "api.invalid",
                                port: Some(443),
                                method: "GET",
                                path: "/",
                            },
                            now,
                            false
                        )
                        .unwrap()
                        .effect,
                    expected,
                    "at {now}"
                );
                let first_active = now >= boundary && now < boundary + 60_000.;
                assert_eq!(
                    current.evaluation.is_addon_enabled(
                        Addon::CredentialGuard,
                        Some("api.invalid"),
                        None,
                        None,
                        now
                    ),
                    !first_active
                );
                assert_eq!(
                    current
                        .evaluate_credential(
                            CredentialRequest {
                                credential_type: "fixture",
                                destination: "api.invalid",
                                path: "/",
                                credential_hmac: None,
                            },
                            now
                        )
                        .unwrap()
                        .effect,
                    if first_active {
                        Effect::Allow
                    } else {
                        Effect::Deny
                    }
                );
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_rule_expiry_uses_live_decision_time_without_watcher_or_source() {
        use super::{Effect, NetworkRequest, Policy};
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("policy.toml");
        let list = path.with_file_name("temporary.txt");
        std::fs::write(&list, "listed.invalid\n").unwrap();
        let remaining_deny = root.path().join("remaining-deny.txt");
        let remaining_allow = root.path().join("remaining-allow.txt");
        std::fs::write(&remaining_deny, "allow.invalid\n").unwrap();
        std::fs::write(&remaining_allow, "deny.invalid\n").unwrap();
        let source = r#"budget=1000
[lists]
temporary='temporary.txt'
remaining_deny='remaining-deny.txt'
remaining_allow='remaining-allow.txt'
[hosts]
'*'={egress='prompt'}
'allow.invalid'={egress='allow',expires=2030-01-01T00:00:00Z}
'deny.invalid'={egress='deny',expires=2030-01-01T00:00:00Z}
'$temporary'={egress='allow',expires=2030-01-01T00:00:00Z}
'$remaining_deny'={egress='deny'}
'$remaining_allow'={egress='allow'}
'meter.invalid'={rate=10}
[controls.credentials]
enabled=false
"#;
        std::fs::write(&path, source).unwrap();
        let config: crate::Config =
            serde_json::from_value(serde_json::json!({"native_product":true,
        "policy_file":path,"data_dir":root.path().join("data"),
        "listeners":[{"agent_id":"worker","socket_path":root.path().join("worker.sock")}],
        "admin_port":0,"readiness_file":root.path().join("ready"),
        "audit_log_path":root.path().join("audit.jsonl"),"flow_store_enabled":false,
        "circuit_breaker_enabled":false}))
            .unwrap();
        let proxy = crate::Proxy::start(config).await.unwrap();
        let active = proxy.runtime.read().unwrap().policy.clone().unwrap();
        let boundary = 1_893_456_000_000.;
        let preview = Policy::native_source(source, &path, None, boundary - 1.).unwrap();
        let request = |host| NetworkRequest {
            agent: Some("worker"),
            host,
            port: Some(443),
            method: "GET",
            path: "/",
        };
        for policy in [&*active, &preview] {
            for _ in 0..2 {
                assert_eq!(
                    policy
                        .evaluate(request("meter.invalid"), boundary - 1., true)
                        .unwrap()
                        .effect,
                    Effect::Allow
                );
            }
        }
        // Proxy's caller drives the watcher. Do not drive it during these decisions.
        assert!(proxy.policy_check_at.is_some());
        for unavailable in [false, true] {
            if unavailable {
                std::fs::remove_file(&path).unwrap();
                std::fs::remove_file(&list).unwrap();
                std::fs::remove_file(&remaining_deny).unwrap();
                std::fs::remove_file(&remaining_allow).unwrap();
            }
            for now in [boundary - 1., boundary, boundary + 1.] {
                for (host, before, after) in [
                    ("allow.invalid", Effect::Allow, Effect::Deny),
                    ("deny.invalid", Effect::Deny, Effect::Allow),
                    ("listed.invalid", Effect::Allow, Effect::Prompt),
                ] {
                    let expected = if now < boundary { before } else { after };
                    let live = active.evaluate(request(host), now, false).unwrap();
                    let offline = preview.evaluate(request(host), now, false).unwrap();
                    assert_eq!(
                        live.effect, expected,
                        "{host}, {now}, unavailable={unavailable}"
                    );
                    assert_eq!(live, offline);
                }
            }
            assert!(Arc::ptr_eq(
                &active,
                proxy.runtime.read().unwrap().policy.as_ref().unwrap()
            ));
            assert_eq!(
                active
                    .evaluate(request("meter.invalid"), boundary + 1., true)
                    .unwrap()
                    .effect,
                Effect::BudgetExceeded,
                "expiry must preserve consumed budgets"
            );
            if !unavailable {
                assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
            }
        }
        proxy.shutdown().await;
    }

    #[test]
    fn host_rule_expiry_survives_native_compilation_and_list_expansion() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("policy.toml");
        std::fs::write(
            root.path().join("temporary.txt"),
            "listed.invalid\n*.listed.invalid\n",
        )
        .unwrap();
        let boundary = 1_893_456_000_000.;
        for (effect, fallback) in [("allow", "deny"), ("deny", "allow")] {
            let source = format!(
                r#"[lists]
    temporary='temporary.txt'
    [hosts]
    '*'={{egress='{fallback}'}}
    'global.invalid'={{egress='{effect}',expires=2030-01-01T00:00:00Z}}
    '*.wild.invalid'={{egress='{effect}',expires='2030-01-01T01:00:00+01:00'}}
    'endpoint.invalid:22'={{egress='{effect}',expires=2030-01-01T00:00:00Z}}
    'agent.invalid'={{egress='{fallback}'}}
    'sub.agent-wild.invalid'={{egress='{fallback}'}}
    '$temporary'={{egress='{effect}',expires=2030-01-01T00:00:00Z}}
    [agents.alice.hosts]
    'agent.invalid'={{egress='{effect}',expires=2030-01-01T00:00:00Z}}
    '*.agent-wild.invalid'={{egress='{effect}',expires=2030-01-01T00:00:00Z}}
    'agent-port.invalid:22'={{egress='{effect}',expires=2030-01-01T00:00:00Z}}
    "#
            );
            let policy = Policy::native_source(&source, &path, None, boundary - 1.).unwrap();
            for now in [boundary - 1., boundary, boundary + 1.] {
                for (host, agent, port, temporary) in [
                    ("global.invalid", None, 443, true),
                    ("sub.wild.invalid", None, 443, true),
                    ("endpoint.invalid", None, 22, true),
                    ("endpoint.invalid", None, 443, false),
                    ("agent.invalid", Some("alice"), 443, true),
                    ("agent.invalid", Some("bob"), 443, false),
                    ("sub.agent-wild.invalid", Some("alice"), 443, true),
                    ("sub.agent-wild.invalid", Some("bob"), 443, false),
                    ("agent-port.invalid", Some("alice"), 22, true),
                    ("agent-port.invalid", Some("bob"), 22, false),
                    ("agent-port.invalid", Some("alice"), 443, false),
                    ("listed.invalid", None, 443, true),
                    ("sub.listed.invalid", None, 443, true),
                ] {
                    let expected = if temporary && now < boundary {
                        effect
                    } else {
                        fallback
                    };
                    let decision = policy
                        .evaluate(
                            NetworkRequest {
                                agent,
                                host,
                                port: Some(port),
                                method: "GET",
                                path: "/",
                            },
                            now,
                            false,
                        )
                        .unwrap();
                    assert_eq!(
                        decision.effect,
                        if expected == "allow" {
                            Effect::Allow
                        } else {
                            Effect::Deny
                        },
                        "{host}:{port}, {agent:?}, {now}, temporary {effect}"
                    );
                }
            }
        }
    }

    #[test]
    fn host_rule_expiry_stops_only_the_expired_managed_list_guard() {
        let root = tempfile::tempdir().unwrap();
        crate::policy_feeds::test_support::write_check_feed(
            root.path(),
            "version",
            "member.invalid",
            10,
        );
        std::fs::remove_file(crate::policy_feeds::snapshot_path(root.path(), "test").unwrap())
            .unwrap();
        let path = root.path().join("policy.toml");
        let source = r#"[lists]
    temporary={feed='test'}
    [hosts]
    '*'={egress='allow'}
    '$temporary'={egress='deny',expires=2030-01-01T00:00:00Z}
    [agents.bob.hosts]
    '$temporary'={egress='deny',expires=2030-01-01T00:01:00Z}
    "#;
        let boundary = 1_893_456_000_000.;
        let policy = Policy::native_source(source, &path, None, boundary - 1.).unwrap();
        std::fs::write(&path, source).unwrap();
        let run = crate::host_runs::AgentRun {
            agent: "alice".into(),
            agent_id: "ag-fixture".into(),
            run_id: "11111111111111111111111111111111".into(),
        };
        let captured = policy
            .full_snapshot(source, &path, "sy-fixture", &run)
            .unwrap();
        std::fs::remove_file(root.path().join("policy-feeds.toml")).unwrap();
        let (preview, _) = captured
            .compile_assessment(source, None, boundary - 1.)
            .unwrap();
        let preview = preview.unwrap();
        let changed = source.replace("2030-01-01T00:00:00Z", "2030-01-01T00:02:00Z");
        let (extended, _) = captured
            .compile_assessment(&changed, None, boundary - 1.)
            .unwrap();
        let extended = extended.unwrap();
        for now in [boundary - 1., boundary, boundary + 1., boundary + 60_000.] {
            for agent in ["alice", "bob"] {
                let deadline = if agent == "bob" {
                    boundary + 60_000.
                } else {
                    boundary
                };
                let decision = policy
                    .evaluate(
                        NetworkRequest {
                            agent: Some(agent),
                            host: "unrelated.invalid",
                            port: Some(443),
                            method: "GET",
                            path: "/",
                        },
                        now,
                        false,
                    )
                    .unwrap();
                assert_eq!(
                    decision.effect,
                    if now < deadline {
                        Effect::Deny
                    } else {
                        Effect::Allow
                    },
                    "{agent}, {now}"
                );
                assert_eq!(
                    decision.matched_resource.as_deref(),
                    Some(if now < deadline { "$temporary" } else { "*" })
                );
                let request = NetworkRequest {
                    agent: Some(agent),
                    host: "unrelated.invalid",
                    port: Some(443),
                    method: "GET",
                    path: "/",
                };
                assert_eq!(preview.evaluate(request, now, false).unwrap(), decision);
                assert_eq!(
                    extended.evaluate(request, now, false).unwrap().effect,
                    Effect::Deny,
                    "the proposed global reference still applies at {now}"
                );
            }
        }
    }

    #[test]
    fn host_rule_expiry_covers_nested_permissions_credentials_and_addon_overrides() {
        let source = r#"[hosts]
'*'={egress='allow',rules=[{action='credential:use',resource='*',effect='deny'}]}
'addons.invalid'={egress='allow',exceptions=['credentials'],expires=2030-01-01T00:00:00Z}
'disabled.invalid'={exceptions=['patterns'],expires=2030-01-01T00:00:00Z}
'credentials.invalid'={rules=[{action='credential:use',resource='credentials.invalid/*',effect='allow',condition={credential='fixture:*'}}],expires=2030-01-01T00:00:00Z}
'nested.invalid'={expires=2030-01-01T00:00:00Z,rules=[{action='network:request',resource='nested.invalid/*',effect='deny'},{action='gateway:request',resource='svc:/temporary',effect='allow'},{action='gateway:risky_route',resource='*',effect='allow'}]}
"#;
        let boundary = 1_893_456_000_000.;
        let policy = Policy::native_source(
            source,
            Path::new("/unused/policy.toml"),
            None,
            boundary - 1.,
        )
        .unwrap();
        for now in [boundary - 1., boundary, boundary + 1.] {
            let active = now < boundary;
            assert_eq!(
                policy
                    .evaluate(
                        NetworkRequest {
                            agent: None,
                            host: "nested.invalid",
                            port: Some(443),
                            method: "GET",
                            path: "/"
                        },
                        now,
                        false
                    )
                    .unwrap()
                    .effect,
                if active { Effect::Deny } else { Effect::Allow }
            );
            assert_eq!(
                policy
                    .evaluate_credential(
                        CredentialRequest {
                            credential_type: "fixture",
                            destination: "credentials.invalid",
                            path: "/",
                            credential_hmac: None
                        },
                        now
                    )
                    .unwrap()
                    .effect,
                if active { Effect::Allow } else { Effect::Deny }
            );
            assert_eq!(
                policy
                    .evaluation
                    .evaluate_gateway_request(
                        GatewayRequest {
                            service: "svc",
                            capability: "read",
                            agent: "alice",
                            method: "GET",
                            path: "/temporary"
                        },
                        None,
                        now
                    )
                    .effect,
                if active { Effect::Allow } else { Effect::Deny }
            );
            assert_eq!(
                policy
                    .evaluation
                    .evaluate_risky_route(
                        RiskyRouteRequest {
                            service: "svc",
                            agent: "alice",
                            account: "default",
                            tactics: &[],
                            enables: &[],
                            irreversible: false,
                            method: "GET",
                            path: "/"
                        },
                        None,
                        now
                    )
                    .effect,
                if active {
                    Effect::Allow
                } else {
                    Effect::Prompt
                }
            );
            for (addon, host) in [
                (Addon::CredentialGuard, "addons.invalid"),
                (Addon::PatternScanner, "disabled.invalid"),
            ] {
                assert_eq!(
                    policy
                        .evaluation
                        .is_addon_enabled(addon, Some(host), None, None, now),
                    !active,
                    "{host}, {now}"
                );
            }
        }
    }

    #[test]
    fn per_agent_credential_allow_isolates_peers_while_global_hosts_remain_compatible() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.toml");
        let source = r#"
[hosts]
"*" = { egress = "allow", unknown_creds = "prompt" }
"shared.example.com" = { allow = ["hmac:shared-fp"] }

[agents.alice]
agent_id = "ag-11111111111111111111111111111111"

[agents.alice.hosts]
"scoped.example.com" = { allow = ["hmac:scoped-fp"] }
"shared.example.com" = { allow = ["hmac:alice-only-fp"] }

[agents.bob]
agent_id = "ag-22222222222222222222222222222222"
"#;
        let policy = Policy::native_source(source, &path, None, 0.0).unwrap();

        let scoped_req = CredentialRequest {
            credential_type: "synthetic",
            destination: "scoped.example.com",
            path: "/v1/data",
            credential_hmac: Some("scoped-fp"),
        };
        assert_eq!(
            policy
                .evaluate_credential_for_run(scoped_req, 0.0, false, Some("alice"), None)
                .unwrap()
                .effect,
            Effect::Allow
        );
        assert_eq!(
            policy
                .evaluate_credential_for_run(scoped_req, 0.0, false, Some("bob"), None)
                .unwrap()
                .effect,
            Effect::Prompt
        );
        assert_eq!(
            policy
                .evaluate_credential_for_run(scoped_req, 0.0, false, None, None)
                .unwrap()
                .effect,
            Effect::Prompt
        );

        let shared_req = CredentialRequest {
            credential_type: "synthetic",
            destination: "shared.example.com",
            path: "/v1/data",
            credential_hmac: Some("shared-fp"),
        };
        for agent in [Some("alice"), Some("bob"), None] {
            assert_eq!(
                policy
                    .evaluate_credential_for_run(shared_req, 0.0, false, agent, None)
                    .unwrap()
                    .effect,
                Effect::Allow,
                "manually authored top-level [hosts] entry must remain backward-compatible for {agent:?}"
            );
        }

        // Same host with both per-agent and global allow entries: alice matches
        // her own allow and still falls back to the global allow; bob only matches global.
        let alice_shared_req = CredentialRequest {
            credential_type: "synthetic",
            destination: "shared.example.com",
            path: "/v1/data",
            credential_hmac: Some("alice-only-fp"),
        };
        assert_eq!(
            policy
                .evaluate_credential_for_run(alice_shared_req, 0.0, false, Some("alice"), None)
                .unwrap()
                .effect,
            Effect::Allow
        );
        assert_eq!(
            policy
                .evaluate_credential_for_run(alice_shared_req, 0.0, false, Some("bob"), None)
                .unwrap()
                .effect,
            Effect::Prompt
        );
    }
}
