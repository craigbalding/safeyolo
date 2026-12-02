//! Host-centred TOML authoring for the native product. Compilation, matching,
//! budgets and service policy remain owned by the existing Policy implementation.

use std::{path::Path, sync::Arc};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{Policy, Result, TimestampPaths, invalid, source::ParsedPolicy};

#[derive(schemars::JsonSchema, Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    #[default]
    Block,
    Warn,
}

impl Action {
    fn blocks(self) -> bool {
        matches!(self, Self::Block)
    }
}

fn enabled() -> bool {
    true
}

/// Name the concrete control on native API/audit envelopes. Only these known
/// fields change; raw context, request bodies and operator evidence are intact.
pub(crate) fn name_control_fields(value: &mut Value) {
    if let Some(fields) = value.as_object_mut() {
        if let Some(name) = fields.shift_remove("addon") {
            let name = name
                .as_str()
                .map(control_label)
                .map(|name| json!(name))
                .unwrap_or(name);
            fields.insert("control".into(), name);
        }
        if fields.get("reason").and_then(Value::as_str) == Some("addon_disabled") {
            fields.insert("reason".into(), json!("control_disabled"));
        }
        if let Some(responder) = fields
            .get_mut("details")
            .and_then(|details| details.get_mut("preempted_by"))
            && let Some(name) = responder.as_str()
        {
            *responder = json!(control_label(name));
        }
        if let Some(audit) = fields.get_mut("audit") {
            name_control_fields(audit);
        }
        for key in ["steps", "not_loaded"] {
            if let Some(steps) = fields.get_mut(key).and_then(Value::as_array_mut) {
                for step in steps {
                    name_control_fields(step);
                }
            }
        }
    }
}

pub(crate) fn control_label(name: &str) -> &str {
    match name {
        "network-guard" | "network_guard" => "network",
        "credential-guard" | "credential_guard" => "credentials",
        "pattern-scanner" | "pattern_scanner" => "patterns",
        "test-context" => "test_context",
        "circuit-breaker" | "circuit_breaker" => "circuits",
        "flow-store" => "capture",
        "flow-recorder" => "capture",
        "request-logger" => "audit",
        "sse-streaming" => "streaming",
        "agent-api" | "agent-api-request-guard" => "agent_api",
        "admin-api" => "admin_api",
        "service-gateway" => "services",
        "policy-engine" => "policy",
        other => other,
    }
}

#[derive(schemars::JsonSchema, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Network {
    pub enabled: bool,
    pub action: Action,
    pub homoglyph: bool,
}

impl Default for Network {
    fn default() -> Self {
        Self {
            enabled: true,
            action: Action::Block,
            homoglyph: true,
        }
    }
}

#[derive(schemars::JsonSchema, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Credentials {
    pub enabled: bool,
    pub action: Action,
    pub detection_level: String,
    pub standard_auth_headers: Vec<String>,
    pub use_default_credential_rules: bool,
    pub safe_headers: SafeHeaders,
    pub entropy: Entropy,
}

impl Default for Credentials {
    fn default() -> Self {
        Self {
            enabled: true,
            action: Action::Block,
            detection_level: "standard".into(),
            standard_auth_headers: [
                "authorization",
                "x-api-key",
                "api-key",
                "x-auth-token",
                "apikey",
                "x-goog-api-key",
            ]
            .map(str::to_owned)
            .into(),
            use_default_credential_rules: true,
            safe_headers: SafeHeaders::default(),
            entropy: Entropy::default(),
        }
    }
}

#[derive(schemars::JsonSchema, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct SafeHeaders {
    pub safe_patterns: Vec<String>,
}

#[derive(schemars::JsonSchema, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Entropy {
    pub min_length: f64,
    pub min_charset_diversity: f64,
    pub min_shannon_entropy: f64,
}

impl Default for Entropy {
    fn default() -> Self {
        Self {
            min_length: 20.,
            min_charset_diversity: 0.5,
            min_shannon_entropy: 3.5,
        }
    }
}

#[derive(schemars::JsonSchema, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Patterns {
    pub enabled: bool,
    pub request: Action,
    pub response: Action,
    pub websocket_request: Action,
    pub websocket_response: Action,
    pub builtin_sets: Vec<String>,
}
impl Default for Patterns {
    fn default() -> Self {
        Self {
            enabled: true,
            request: Action::Block,
            response: Action::Block,
            websocket_request: Action::Block,
            websocket_response: Action::Block,
            builtin_sets: Vec::new(),
        }
    }
}

#[derive(schemars::JsonSchema, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct TestContext {
    pub action: Action,
    pub inject_declared: bool,
    pub declared_ttl: Value,
    pub target_hosts: Vec<String>,
}

impl Default for TestContext {
    fn default() -> Self {
        Self {
            action: Action::Block,
            inject_declared: false,
            declared_ttl: json!(900),
            target_hosts: Vec::new(),
        }
    }
}

#[derive(schemars::JsonSchema, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Circuits {
    #[serde(default = "enabled")]
    pub enabled: bool,
    pub failure_threshold: i64,
    pub success_threshold: i64,
    pub timeout_seconds: f64,
    pub half_open_max_requests: i64,
    pub use_exponential_backoff: bool,
    pub max_timeout_seconds: f64,
    pub backoff_multiplier: f64,
    pub jitter_factor: f64,
    pub streak_decay_seconds: f64,
    pub excluded_domains: Vec<String>,
}

impl Default for Circuits {
    fn default() -> Self {
        Self {
            enabled: true,
            failure_threshold: 5,
            success_threshold: 2,
            timeout_seconds: 60.,
            half_open_max_requests: 3,
            use_exponential_backoff: true,
            max_timeout_seconds: 3600.,
            backoff_multiplier: 2.,
            jitter_factor: 0.3,
            streak_decay_seconds: 3600.,
            excluded_domains: Vec::new(),
        }
    }
}

#[derive(schemars::JsonSchema, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
#[schemars(extend("x-scope" = "Local native policy controls", "x-lifetime" = "Saved policy; activation through the current policy owner", "x-effects" = "Configure network, credential, pattern, test-context and circuit controls. Defaults come from the returned types.", "x-dependencies" = "Native policy compiler and current policy application authority", "x-gaps" = "Typed controls do not describe the entire dynamic host/rule/check policy document."))]
pub struct Controls {
    pub network: Network,
    pub credentials: Credentials,
    pub patterns: Patterns,
    pub test_context: TestContext,
    pub circuits: Circuits,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
struct Logging {
    quiet_hosts: QuietHosts,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
struct QuietHosts {
    hosts: Vec<String>,
    paths: std::collections::BTreeMap<String, Vec<String>>,
}

impl Controls {
    pub(crate) fn validate(&self) -> Result<()> {
        if !self
            .test_context
            .declared_ttl
            .as_number()
            .is_some_and(|number| {
                number
                    .to_string()
                    .parse::<super::BigInt>()
                    .is_ok_and(|value| value > super::BigInt::from(0))
            })
        {
            return Err(invalid(
                "controls.test_context.declared_ttl must be a positive integer",
            ));
        }
        Ok(())
    }

    pub(crate) fn configure(&self, config: &mut crate::Config) {
        config.network_guard_enabled = self.network.enabled;
        config.network_guard_block = self.network.action.blocks();
        config.network_guard_homoglyph = self.network.homoglyph;
        config.credential_guard_block = self.credentials.action.blocks();
        config.circuit_breaker_enabled = self.circuits.enabled;
        config.test_context_block = self.test_context.action.blocks();
        config.test_context_inject_declared = self.test_context.inject_declared;
        config.test_context_declared_ttl = self.test_context.declared_ttl.clone();
        config.inspection = config
            .policy_file
            .as_ref()
            .filter(|_| self.patterns.enabled)
            .map(|path| crate::Inspection {
                policy_file: path.clone(),
                block_request: self.patterns.request.blocks(),
                block_response: self.patterns.response.blocks(),
                block_websocket_request: self.patterns.websocket_request.blocks(),
                block_websocket_response: self.patterns.websocket_response.blocks(),
            });
    }
}

#[derive(Clone)]
pub(super) struct Snapshot {
    source: Zeroizing<String>,
    pub(super) authored: Value,
    timestamps: super::TimestampPaths,
    pub(crate) controls: Controls,
    pub(crate) delegations: std::collections::BTreeMap<String, super::delegation::Delegation>,
    pub(crate) identity_root: std::path::PathBuf,
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        crate::credentials::wipe_json(&mut self.authored);
    }
}

impl Policy {
    /// Preserve FILE-relative named-list references when a candidate is saved
    /// under the instance root. Inline lists and absolute paths stay unchanged.
    pub fn read_native_candidate(path: &Path) -> Result<Zeroizing<String>> {
        let source = Zeroizing::new(
            std::fs::read_to_string(path).map_err(|error| invalid(error.to_string()))?,
        );
        let (mut document, context) = super::parse_toml_for_edit(&source)?;
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let parent = if parent.is_absolute() {
            parent.to_owned()
        } else {
            std::env::current_dir()
                .map_err(|error| invalid(error.to_string()))?
                .join(parent)
        };
        if let Some(lists) = document
            .get_mut("lists")
            .and_then(toml_edit::Item::as_table_like_mut)
        {
            for (_name, entry) in lists.iter_mut() {
                if let Some(value) = entry.as_str() {
                    let value = Path::new(value);
                    if value.is_relative() {
                        let path = parent.join(value);
                        *entry = toml_edit::value(
                            path.to_str()
                                .ok_or_else(|| invalid("named list path must be Unicode"))?,
                        );
                    }
                }
            }
        }
        if let Some(checks) = document
            .get_mut("checks")
            .and_then(toml_edit::Item::as_table_like_mut)
        {
            for (_, check) in checks.iter_mut() {
                if let Some(source) = check.get_mut("source")
                    && source
                        .get("kind")
                        .and_then(toml_edit::Item::as_str)
                        .is_some_and(|kind| matches!(kind, "recorded" | "job"))
                    && let field =
                        if source.get("kind").and_then(toml_edit::Item::as_str) == Some("job") {
                            "spec"
                        } else {
                            "path"
                        }
                    && let Some(path) = source.get(field).and_then(toml_edit::Item::as_str)
                {
                    let path = Path::new(path);
                    if path.is_relative() {
                        let path = parent.join(path);
                        source[field] = toml_edit::value(
                            path.to_str()
                                .ok_or_else(|| invalid("check evidence path must be Unicode"))?,
                        );
                    }
                }
            }
        }
        if let Some(jobs) = document
            .get_mut("jobs")
            .and_then(toml_edit::Item::as_table_like_mut)
        {
            for (_, job) in jobs.iter_mut() {
                if let Some(spec) = job.get("spec").and_then(toml_edit::Item::as_str) {
                    let spec = Path::new(spec);
                    if spec.is_relative() {
                        job["spec"] = toml_edit::value(
                            parent
                                .join(spec)
                                .to_str()
                                .ok_or_else(|| invalid("job spec path must be Unicode"))?,
                        );
                    }
                }
                if let Some(results) = job
                    .get_mut("results")
                    .and_then(toml_edit::Item::as_array_mut)
                {
                    for result in results
                        .iter_mut()
                        .filter_map(toml_edit::Value::as_inline_table_mut)
                    {
                        if let Some(file) = result.get("file").and_then(toml_edit::Value::as_str) {
                            let file = Path::new(file);
                            if file.is_relative() {
                                result["file"] =
                                    toml_edit::Value::from(parent.join(file).to_str().ok_or_else(
                                        || invalid("job result path must be Unicode"),
                                    )?);
                            }
                        }
                    }
                }
                if let Some(results) = job
                    .get_mut("results")
                    .and_then(toml_edit::Item::as_array_of_tables_mut)
                {
                    for result in results.iter_mut() {
                        if let Some(file) = result.get("file").and_then(toml_edit::Item::as_str) {
                            let file = Path::new(file);
                            if file.is_relative() {
                                result["file"] =
                                    toml_edit::value(parent.join(file).to_str().ok_or_else(
                                        || invalid("job result path must be Unicode"),
                                    )?);
                            }
                        }
                    }
                }
            }
        }
        Ok(Zeroizing::new(super::restore_large_toml_integers(
            &document.to_string(),
            &context,
        )))
    }

    /// Compile a candidate for the selected policy directory. Local filenames
    /// remain relative to the candidate; feed names belong to that directory.
    pub fn from_native_candidate(path: &Path, directory: &Path) -> Result<Self> {
        let source = Self::read_native_candidate(path)?;
        Self::native_source(
            &source,
            &directory.join("policy.toml"),
            None,
            super::current_time_ms(),
        )
    }

    /// Validate retained project source without capturing deployment feed state.
    /// The project resolver supplies local lists at private staged paths. Other
    /// source validation and compilation use the ordinary native owner.
    pub(crate) fn check_project_source(
        source: &str,
        directory: &Path,
        registry: Option<Arc<crate::services::Registry>>,
    ) -> Result<Self> {
        Self::check_project_version(&super::parse_toml_document(source)?)?;
        Self::native_source_inputs(
            source,
            &directory.join("policy.toml"),
            registry,
            super::current_time_ms(),
            None,
            false,
        )
        .map(|(policy, _)| policy)
    }

    pub(crate) fn check_project_version(document: &Value) -> Result<()> {
        if let Some(version) = document.get("version")
            && version.as_str() != Some("2.0")
        {
            return Err(invalid(
                "unsupported native project policy version (expected 2.0)",
            ));
        }
        Ok(())
    }

    /// Read-only checking resolves named list files relative to FILE. Neither
    /// expiry pruning nor a quota evaluation is persisted by this operation.
    pub fn from_native_path(path: &Path) -> Result<Self> {
        let source = Zeroizing::new(
            std::fs::read_to_string(path).map_err(|error| invalid(error.to_string()))?,
        );
        Self::native_source(&source, path, None, super::current_time_ms())
    }

    pub(crate) fn native_source(
        source: &str,
        path: &Path,
        registry: Option<Arc<crate::services::Registry>>,
        now_ms: f64,
    ) -> Result<Self> {
        Self::native_source_with_expired_hosts(source, path, registry, now_ms, None)
            .map(|(policy, _)| policy)
    }

    pub(crate) fn native_source_with_expired_hosts(
        source: &str,
        path: &Path,
        registry: Option<Arc<crate::services::Registry>>,
        now_ms: f64,
        previous: Option<&Self>,
    ) -> Result<(Self, super::ExpiredHosts)> {
        Self::native_source_inputs(source, path, registry, now_ms, previous, true)
    }

    pub(super) fn native_source_inputs(
        source: &str,
        path: &Path,
        registry: Option<Arc<crate::services::Registry>>,
        now_ms: f64,
        previous: Option<&Self>,
        load_inputs: bool,
    ) -> Result<(Self, super::ExpiredHosts)> {
        let (mut authored, mut timestamps) = super::parse_toml_with_timestamps(source)?;
        validate_authoring(&authored)?;
        let registry = crate::host_execution::catalogue_registry(
            &authored,
            registry,
            (now_ms / 1000.0) as u64,
        )
        .map_err(|error| invalid(format!("host catalogues: {error}")))?;
        let controls: Controls = serde_json::from_value(
            authored
                .get("controls")
                .cloned()
                .unwrap_or_else(|| json!({})),
        )
        .map_err(|error| invalid(format!("controls: {error}")))?;
        controls.validate()?;
        let expired = super::expired_host_entries(&authored, now_ms)?;
        for (agent, host) in &expired {
            let hosts = match agent.as_deref() {
                Some(agent) => authored
                    .get_mut("agents")
                    .and_then(|agents| agents.get_mut(agent))
                    .and_then(|agent| agent.get_mut("hosts")),
                None => authored.get_mut("hosts"),
            };
            if let Some(hosts) = hosts.and_then(Value::as_object_mut) {
                hosts.shift_remove(host);
            }
        }
        let mut fields = authored.as_object().expect("TOML root is a table").clone();
        fields.shift_remove("controls");
        fields.shift_remove("approval_delegations");
        fields.shift_remove("support_grants");
        fields.shift_remove("host_catalogues");
        fields.shift_remove("host_bindings");
        // Approval receipts belong to the saved host permission. They are not
        // evaluator fields; keep the authoritative authored copy for outcome
        // reconciliation while compiling only existing egress/rate inputs.
        if let Some(agents) = fields.get_mut("agents").and_then(Value::as_object_mut) {
            for agent in agents.values_mut() {
                if let Some(hosts) = agent.get_mut("hosts").and_then(Value::as_object_mut) {
                    for host in hosts.values_mut() {
                        if let Some(host) = host.as_object_mut() {
                            host.shift_remove("approval_request_id");
                            host.shift_remove("approval_action");
                            host.shift_remove("approval_id");
                            host.shift_remove("credential_approval_ids");
                        }
                    }
                }
            }
        }
        if let Some(hosts) = fields.get_mut("hosts").and_then(Value::as_object_mut) {
            for host in hosts.values_mut() {
                if let Some(host) = host.as_object_mut() {
                    host.shift_remove("approval_id");
                    host.shift_remove("credential_approval_ids");
                }
            }
        }
        // Approval receipts accompany committed policy effects. They are not
        // permissions and must not enter the compiled baseline.
        fields.shift_remove("approval_results");
        let logging: Logging =
            serde_json::from_value(fields.shift_remove("logging").unwrap_or_else(|| json!({})))
                .map_err(|error| invalid(format!("logging: {error}")))?;
        // An absent hosts table still has host-centred defaults. Advanced
        // authored permissions continue through the same compiler.
        if !fields.contains_key("permissions") {
            fields.entry("hosts").or_insert_with(|| json!({}));
        }
        compile_exceptions(&mut fields, &mut timestamps)?;
        // These are compiler inputs for the existing consumers, never another
        // operator document. Normal native loading never reads addons.yaml.
        fields.insert("addons".into(), json!({
            "credential_guard": controls.credentials,
            "circuit_breaker": controls.circuits,
            "test_context": {"target_hosts": controls.test_context.target_hosts},
            "pattern_scanner": {"enabled": controls.patterns.enabled, "builtin_sets": controls.patterns.builtin_sets},
            "request_logger": {"quiet_hosts": logging.quiet_hosts},
        }));
        let authored_timestamps = timestamps.clone();
        let fields = super::normalize_toml(fields, &mut timestamps)?;
        let gateway_policy =
            previous
                .filter(|_| fields.contains_key("hosts"))
                .and_then(|previous| {
                    previous.gateway_policy_to_retain(
                        &authored,
                        &authored_timestamps,
                        registry.as_ref(),
                    )
                });
        let mut policy = Self::from_document_inputs(
            ParsedPolicy {
                document: fields,
                timestamps,
            },
            path.parent(),
            registry,
            false,
            gateway_policy,
            load_inputs,
        )?;
        policy.native = Some(Snapshot {
            identity_root: path.parent().unwrap_or(Path::new(".")).to_owned(),
            delegations: super::delegation::parse(&authored)?,
            source: Zeroizing::new(source.to_owned()),
            authored,
            timestamps: authored_timestamps,
            controls,
        });
        policy.baseline_path = Some(path.to_owned());
        Ok((policy, expired))
    }

    pub(crate) fn reload_native_source(&self, source: &str, path: &Path) -> Result<Self> {
        self.reload_native_source_at(source, path, super::current_time_ms())
    }

    pub(crate) fn reload_native_source_at(
        &self,
        source: &str,
        path: &Path,
        now_ms: f64,
    ) -> Result<Self> {
        let (mut replacement, _) = Self::native_source_with_expired_hosts(
            source,
            path,
            self.gateway().and_then(|gateway| gateway.registry()),
            now_ms,
            Some(self),
        )?;
        replacement.budgets = self.budgets.clone();
        replacement.evaluations = self.evaluations.clone();
        replacement.task = self.task.clone();
        if let Some(native) = &self.native {
            replacement.set_identity_root(native.identity_root.clone());
        }
        Ok(replacement)
    }

    /// Credential/network approvals publish new rules without replacing an
    /// unchanged service credential. Gateway scope or catalogue changes still
    /// compile a fresh snapshot, and startup has no prior tokens to retain.
    fn gateway_policy_to_retain(
        &self,
        authored: &Value,
        timestamps: &super::TimestampPaths,
        registry: Option<&Arc<crate::services::Registry>>,
    ) -> Option<&Self> {
        let previous = self.native.as_ref()?;
        if previous.authored.get("hosts").is_none()
            && previous.authored.get("permissions").is_some()
        {
            return None;
        }
        let gateway = self.gateway.as_ref()?;
        match (gateway.registry().as_ref(), registry) {
            (Some(old), Some(new)) if Arc::ptr_eq(old, new) => {}
            (None, None) => {}
            _ => return None,
        }
        let same = |path: &[&str]| {
            path.iter()
                .try_fold(&previous.authored, |value, key| value.get(*key))
                == path.iter().try_fold(authored, |value, key| value.get(*key))
                && previous.timestamps.projected(path) == timestamps.projected(path)
        };
        if !same(&["services"]) || !same(&["gateway"]) {
            return None;
        }
        let empty = serde_json::Map::new();
        let old_agents = previous.authored["agents"].as_object().unwrap_or(&empty);
        let agents = authored["agents"].as_object().unwrap_or(&empty);
        if !old_agents.keys().eq(agents.keys()) {
            return None;
        }
        for agent in agents.keys() {
            for field in [
                "agent_id",
                "services",
                "service_grants",
                "binding_grants",
                "contract_bindings",
            ] {
                if !same(&["agents", agent, field]) {
                    return None;
                }
            }
        }
        for document in [&previous.authored, authored] {
            for (host, config) in document["hosts"].as_object().unwrap_or(&empty) {
                if config.get("service").is_some() && !same(&["hosts", host, "service"]) {
                    return None;
                }
            }
        }
        Some(self)
    }

    pub(crate) fn native_controls(&self) -> Option<&Controls> {
        self.native.as_ref().map(|native| &native.controls)
    }

    pub(crate) fn retain_runtime_state(&mut self, previous: &Self) {
        self.budgets = previous.budgets.clone();
        self.evaluations = previous.evaluations.clone();
        self.task = previous.task.clone();
        if let Some(native) = &previous.native {
            self.set_identity_root(native.identity_root.clone());
        }
    }

    pub(crate) fn set_identity_root(&mut self, root: std::path::PathBuf) {
        if let Some(native) = self.native.as_mut() {
            native.identity_root = root;
        }
    }

    pub(crate) fn identity_root(&self) -> Option<&Path> {
        self.native
            .as_ref()
            .map(|native| native.identity_root.as_path())
    }

    pub(crate) fn source_path(&self) -> Option<&Path> {
        self.baseline_path.as_deref()
    }

    pub fn agent_run(&self, name: &str) -> Option<crate::host_runs::AgentRun> {
        crate::host_runs::authority(
            &self.native.as_ref()?.identity_root,
            name,
            self.evidence_agent_id(name)?,
        )
    }

    pub(crate) fn set_native_source(&mut self, source: String) {
        if let Some(native) = self.native.as_mut() {
            native.source = Zeroizing::new(source);
        }
    }

    pub(crate) fn native_source_text(&self) -> Option<&str> {
        self.native.as_ref().map(|native| native.source.as_str())
    }

    /// Authored selectors and effects of these feed snapshots. Membership itself
    /// is excluded: accepting evidence must not change an approval's authority.
    pub(crate) fn signal_list_scope(&self, feeds: &[String]) -> Option<Value> {
        let native = self.native.as_ref()?;
        let mut hosts = serde_json::Map::new();
        if let Some(lists) = native.authored["lists"].as_object() {
            for (alias, definition) in lists {
                if !feeds.iter().any(|feed| definition["feed"] == *feed) {
                    continue;
                }
                let key = format!("${alias}");
                let mut agents = serde_json::Map::new();
                if let Some(configured) = native.authored["agents"].as_object() {
                    for (agent, config) in configured {
                        if let Some(effect) = config["hosts"].get(&key) {
                            agents.insert(agent.clone(), effect.clone());
                        }
                    }
                }
                hosts.insert(
                    alias.clone(),
                    json!({"definition":definition,
                    "global":native.authored["hosts"].get(&key),"agents":agents}),
                );
            }
        }
        let selected = self.checks.checks.iter().filter(|(_, check)| {
            matches!(&check.source, super::checks::EvidenceSource::Feed { name } if feeds.contains(name))
        }).map(|(name, check)| (name.clone(), check.clone())).collect::<std::collections::BTreeMap<_,_>>();
        let rules = self
            .checks
            .rules
            .iter()
            .filter(|rule| {
                let mut names = std::collections::BTreeSet::new();
                rule.when.names(&mut names);
                names.iter().any(|name| selected.contains_key(name))
            })
            .collect::<Vec<_>>();
        Some(
            json!({"hosts":hosts,"checks":selected,"check_rules":rules,"network":native.controls.network}),
        )
    }

    pub(crate) fn native_view(&self, path: &Path) -> Option<Value> {
        let native = self.native.as_ref()?;
        let mut effective = native.authored.clone();
        effective["controls"] =
            serde_json::to_value(&native.controls).expect("validated native controls");
        effective["logging"] = json!({"quiet_hosts": self.request_logger_settings().value()});
        if native.authored.get("host_catalogues").is_some() {
            effective["host_catalogue_status"] = crate::host_execution::catalogue_statuses(
                &native.authored,
                crate::host_execution::now(),
            )
            .unwrap_or_else(|error| json!({"state":"unavailable", "reason":error.to_string()}));
        }
        let mut sources = serde_json::Map::new();
        sources.insert("policy".into(), json!(path));
        if native.authored.get("lists").is_some() {
            let mut lists = serde_json::Map::new();
            for (name, list) in &self.list_files {
                lists.insert(name.clone(), json!(list.hosts));
                sources.insert(format!("lists.{name}"), json!(list.path));
            }
            effective["lists"] = Value::Object(lists);
        }
        fn settings_sources(
            effective: &Value,
            authored: Option<&Value>,
            prefix: &str,
            path: &Path,
            sources: &mut serde_json::Map<String, Value>,
        ) {
            if let Some(fields) = effective.as_object() {
                for (key, value) in fields {
                    settings_sources(
                        value,
                        authored.and_then(|value| value.get(key)),
                        &format!("{prefix}.{key}"),
                        path,
                        sources,
                    );
                }
            } else {
                sources.insert(
                    prefix.into(),
                    if authored.is_some() {
                        json!(path)
                    } else {
                        json!("default")
                    },
                );
            }
        }
        settings_sources(
            &effective["controls"],
            native.authored.get("controls"),
            "controls",
            path,
            &mut sources,
        );
        settings_sources(
            &effective["logging"],
            native.authored.get("logging"),
            "logging",
            path,
            &mut sources,
        );
        Some(json!({"effective":effective, "sources":sources, "permission_count":self.rules.len()}))
    }

    pub(crate) fn host_bindings(
        &self,
    ) -> Result<std::collections::BTreeMap<String, crate::host_execution::gateway::Binding>> {
        match &self.native {
            Some(native) => crate::host_execution::gateway::bindings(&native.authored)
                .map_err(|error| invalid(format!("host bindings: {error}"))),
            None => Ok(Default::default()),
        }
    }

    pub(crate) fn native_sensor_config(
        &self,
    ) -> Option<std::result::Result<Value, super::BaselineSerializationError>> {
        let native = self.native.as_ref()?;
        // Preserve the Agent API's sensor projection, including active task
        // rules. Operator service bindings and other agents' settings belong
        // only in the authenticated operator policy view.
        Some(self.sensor_config().map(|mut config| {
            if let Some(mut settings) = config.as_object_mut().unwrap().shift_remove("addons") {
                crate::credentials::wipe_json(&mut settings);
            }
            config["controls"] =
                serde_json::to_value(&native.controls).expect("validated native controls");
            config["logging"] = json!({"quiet_hosts": self.request_logger_settings().value()});
            config
        }))
    }

    pub(crate) fn native_list_file_status(&self) -> serde_json::Map<String, Value> {
        self.list_files
            .iter()
            .map(|(name, list)| {
                let mut status = json!({"source":list.path});
                if let Some(agents) = &list.agents {
                    status["agents"] = json!(agents);
                }
                if let Some(managed) = &list.managed {
                    status["active_snapshot"] = managed.status(super::current_time_ms());
                    match crate::policy_feeds::load_list(
                        self.baseline_path
                            .as_deref()
                            .and_then(Path::parent)
                            .unwrap_or(Path::new(".")),
                        &managed.name,
                    ) {
                        Ok(saved) => {
                            let same = saved == *managed;
                            status["saved_matches_active"] = json!(same);
                            status["status"] = json!(if same { "active" } else { "saved_differs" });
                        }
                        Err(_) => {
                            status["saved_matches_active"] = json!(false);
                            status["status"] = json!("saved_unreadable");
                        }
                    }
                    return (name.clone(), status);
                }
                match std::fs::read_to_string(&list.path) {
                    Ok(saved) => {
                        let saved = Zeroizing::new(saved);
                        let matches = saved.as_str() == list.source.as_str();
                        status["saved_matches_active"] = json!(matches);
                        status["status"] = json!(if matches { "active" } else { "saved_differs" });
                    }
                    Err(error) => {
                        status["saved_matches_active"] = json!(false);
                        status["status"] = json!("saved_unreadable");
                        status["saved_error"] = json!(error.to_string());
                    }
                }
                (name.clone(), status)
            })
            .collect()
    }
}

fn validate_authoring(document: &Value) -> Result<()> {
    crate::host_execution::gateway::bindings(document)
        .map_err(|error| invalid(format!("host bindings: {error}")))?;
    super::authority::validate(document)?;
    super::support::parse(document)?;
    super::delegation::parse(document)?;
    super::delegation::validate_grants(document)?;
    let fields = document
        .as_object()
        .ok_or_else(|| invalid("policy must be a table"))?;
    for key in [
        "addons",
        "required",
        "domains",
        "clients",
        "simple_permissions",
        "metadata",
        "global_budget",
        "credentials",
        "credential_rules",
        "test_context_rules",
    ] {
        if fields.contains_key(key) {
            let hint = if matches!(key, "credential_rules" | "credentials") {
                "; use [credential.<name>] with match = ['...'] for custom classifiers"
            } else {
                ""
            };
            return Err(invalid(format!(
                "policy.toml: unsupported field '{key}'{hint}"
            )));
        }
    }
    validate_hosts(fields.get("hosts"), "hosts")?;
    if let Some(jobs) = fields.get("jobs") {
        for (name, job) in super::object(jobs, "jobs")? {
            crate::jobs::scheduled::configuration(job)
                .map_err(|error| invalid(format!("jobs.{name}: {error}")))?;
        }
    }
    if let Some(agents) = fields.get("agents") {
        for (name, agent) in super::object(agents, "agents")? {
            let agent = super::object(agent, &format!("agents.{name}"))?;
            reject_replaced_fields(agent, &format!("agents.{name}"))?;
            if let Some(egress) = agent.get("egress") {
                super::egress_effect(egress)?;
            }
            validate_hosts(agent.get("hosts"), &format!("agents.{name}.hosts"))?;
            super::evidence::validate_reads(agent.get("evidence_reads"))?;
            if let Some(lifecycle) = agent.get("lifecycle") {
                crate::host_lifecycle::scheduled::configuration(lifecycle)
                    .map_err(|error| invalid(error.to_string()))?;
            }
        }
    }
    Ok(())
}

fn validate_hosts(hosts: Option<&Value>, path: &str) -> Result<()> {
    if let Some(hosts) = hosts {
        for (name, host) in super::object(hosts, path)? {
            let fields = super::object(host, &format!("{path}.{name}"))?;
            reject_replaced_fields(fields, &format!("{path}.{name}"))?;
            if let Some(egress) = fields.get("egress") {
                super::egress_effect(egress)?;
            }
        }
    }
    Ok(())
}

fn reject_replaced_fields(fields: &serde_json::Map<String, Value>, path: &str) -> Result<()> {
    for key in [
        "addons",
        "bypass",
        "credentials",
        "rate_limit",
        "unknown_credentials",
    ] {
        if fields.contains_key(key) {
            return Err(invalid(format!("{path}: unsupported field '{key}'")));
        }
    }
    Ok(())
}

fn control_name(name: &str) -> Result<&'static str> {
    match name {
        "network" => Ok("network_guard"),
        "credentials" => Ok("credential_guard"),
        "circuits" => Ok("circuit_breaker"),
        "streaming" => Ok("sse_streaming"),
        "patterns" => Ok("pattern_scanner"),
        _ => Err(invalid(format!("unknown policy control '{name}'"))),
    }
}

fn compile_exceptions(
    fields: &mut serde_json::Map<String, Value>,
    timestamps: &mut TimestampPaths,
) -> Result<()> {
    fn compile(fields: &mut serde_json::Map<String, Value>) -> Result<()> {
        if let Some(exceptions) = fields.shift_remove("exceptions") {
            let names = super::string_array(&exceptions, "exceptions")?;
            let names = names
                .iter()
                .map(|name| control_name(name).map(str::to_owned))
                .collect::<Result<Vec<_>>>()?;
            fields.insert("bypass".into(), json!(names));
        }
        Ok(())
    }
    if let Some(hosts) = fields.get_mut("hosts").and_then(Value::as_object_mut) {
        for (host, entry) in hosts {
            if let Some(entry) = entry.as_object_mut() {
                compile(entry)?;
            }
            // Exception values are strings; their original timestamp provenance
            // cannot be used as a forgeable control name.
            if timestamps.has_under(&["hosts", host, "exceptions"]) {
                return Err(invalid("exceptions must contain control names"));
            }
        }
    }
    if let Some(agents) = fields.get_mut("agents").and_then(Value::as_object_mut) {
        for (_agent, entry) in agents {
            if let Some(entry) = entry.as_object_mut() {
                compile(entry)?;
                if let Some(hosts) = entry.get_mut("hosts").and_then(Value::as_object_mut) {
                    for entry in hosts.values_mut() {
                        if let Some(entry) = entry.as_object_mut() {
                            compile(entry)?;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nondefault_control_flags_reach_existing_runtime_consumers() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("policy.toml");
        let config_path = directory.path().join("config.toml");
        std::fs::write(&config_path, "").unwrap();
        let source = r#"
[controls.network]
enabled=false
action="warn"
homoglyph=false
[controls.credentials]
enabled=false
action="warn"
[controls.patterns]
enabled=false
request="warn"
response="warn"
websocket_request="warn"
websocket_response="warn"
[controls.circuits]
enabled=false
failure_threshold=-1
success_threshold=-2
half_open_max_requests=-3
[controls.test_context]
action="warn"
"#;
        let policy = Policy::native_source(source, &path, None, 0.).unwrap();
        let mut config = crate::native_config::read(&config_path).unwrap();
        policy.native_controls().unwrap().configure(&mut config);
        assert!(
            !config.network_guard_enabled
                && !config.network_guard_block
                && !config.network_guard_homoglyph
        );
        assert!(
            !config.credential_guard_block
                && !config.circuit_breaker_enabled
                && !config.test_context_block
        );
        assert!(config.inspection.is_none());
        assert!(!policy.is_addon_enabled(
            super::super::Addon::CredentialGuard,
            Some("owned.invalid"),
            Some("alice")
        ));
        let sensor = policy.sensor_config().unwrap();
        assert_eq!(sensor["addons"]["circuit_breaker"]["failure_threshold"], -1);
        assert_eq!(sensor["addons"]["circuit_breaker"]["success_threshold"], -2);
        assert_eq!(
            sensor["addons"]["circuit_breaker"]["half_open_max_requests"],
            -3
        );
        let enabled = Policy::native_source(
            &source.replace("enabled=false", "enabled=true"),
            &path,
            None,
            0.,
        )
        .unwrap();
        enabled.native_controls().unwrap().configure(&mut config);
        let inspection = config.inspection.unwrap();
        assert!(
            !inspection.block_request
                && !inspection.block_response
                && !inspection.block_websocket_request
                && !inspection.block_websocket_response
        );
    }

    #[test]
    fn named_controls_feed_existing_detectors_and_report_nested_sources() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("policy.toml");
        let source = r#"
[hosts]
"*"={egress="deny"}
"exempt.invalid"={exceptions=["patterns"]}
[controls.credentials]
detection_level="paranoid"
standard_auth_headers=["x-owned-auth"]
use_default_credential_rules=false
[controls.credentials.entropy]
min_length=8
min_charset_diversity=0.25
min_shannon_entropy=2.0
[controls.credentials.safe_headers]
safe_patterns=["^owned-.*$"]
[controls.patterns]
builtin_sets=["secrets"]
request="warn"
[controls.circuits]
failure_threshold=2
success_threshold=1
timeout_seconds=9
half_open_max_requests=1
use_exponential_backoff=false
max_timeout_seconds=10
backoff_multiplier=1.5
jitter_factor=0.0
streak_decay_seconds=13
excluded_domains=["owned.invalid"]
[controls.test_context]
target_hosts=["owned.invalid"]
inject_declared=true
declared_ttl=4
[logging.quiet_hosts]
hosts=["quiet.invalid"]
[logging.quiet_hosts.paths]
"owned.invalid"=["/events/*"]
"#;
        let policy = Policy::native_source(source, &path, None, 0.).unwrap();
        policy
            .with_credential_guard_config(|value| {
                let settings = &value["addons"]["credential_guard"];
                assert_eq!(settings["detection_level"], "paranoid");
                assert_eq!(settings["standard_auth_headers"], json!(["x-owned-auth"]));
                assert_eq!(settings["use_default_credential_rules"], false);
                assert_eq!(
                    settings["safe_headers"]["safe_patterns"],
                    json!(["^owned-.*$"])
                );
                assert_eq!(
                    settings["entropy"],
                    json!({"min_length":8.0,"min_charset_diversity":0.25,"min_shannon_entropy":2.0})
                );
            })
            .unwrap();
        let sensor = policy.sensor_config().unwrap();
        assert_eq!(
            sensor["addons"]["test_context"]["target_hosts"],
            json!(["owned.invalid"])
        );
        assert_eq!(
            sensor["addons"]["pattern_scanner"]["builtin_sets"],
            json!(["secrets"])
        );
        assert_eq!(sensor["addons"]["circuit_breaker"]["failure_threshold"], 2);
        assert!(!policy.is_addon_enabled(
            super::super::Addon::PatternScanner,
            Some("exempt.invalid"),
            Some("alice")
        ));
        assert!(policy.is_addon_enabled(
            super::super::Addon::PatternScanner,
            Some("neighbor.invalid"),
            Some("alice")
        ));
        let quiet = crate::request_logger::RequestLogger::default();
        let writer = crate::audit::Writer::new(
            directory.path().join("audit.jsonl"),
            crate::audit::Settings::default(),
        );
        let mut exchange = crate::request_logger::Exchange::new(
            crate::audit::Attribution::default(),
            Some("alice".into()),
        );
        // The existing logger consumes the compiled quiet rule, without loading a sibling file.
        quiet
            .request(
                Some(&policy),
                &mut exchange,
                &crate::request_logger::Request {
                    method: "GET",
                    parsed: Ok(crate::request_logger::PrettyUrl {
                        host: "quiet.invalid",
                        path: "/",
                    }),
                    request_id: None,
                    client: None,
                },
                || Ok(0),
                &writer,
            )
            .unwrap();
        assert!(exchange.quieted());
        assert!(writer.shutdown(std::time::Duration::from_secs(3)).unwrap());
        let view = policy.native_view(&path).unwrap();
        assert_eq!(
            view["sources"]["controls.credentials.entropy.min_length"],
            json!(path)
        );
        assert_eq!(
            view["sources"]["controls.credentials.entropy.min_shannon_entropy"],
            json!(path)
        );
        assert_eq!(view["sources"]["controls.network.action"], "default");
        assert_eq!(
            view["effective"]["controls"]["circuits"]["streak_decay_seconds"],
            13.0
        );
        assert!(view["effective"].get("addons").is_none());
    }

    #[test]
    fn native_control_labels_do_not_rewrite_raw_evidence() {
        let raw = json!({"addon":"user-annotation","reason":"addon_disabled"});
        let mut value = json!({"addon":"pattern-scanner","steps":[{"addon":"network-guard","reason":"addon_disabled"}],
            "context":raw,"details":raw,"body":raw});
        name_control_fields(&mut value);
        assert_eq!(value["control"], "patterns");
        assert_eq!(
            value["steps"][0],
            json!({"control":"network","reason":"control_disabled"})
        );
        for field in ["context", "details", "body"] {
            assert_eq!(value[field], raw);
        }
    }

    #[test]
    fn native_gateway_tokens_follow_service_scope_and_named_list_changes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("policy.toml");
        let list = directory.path().join("destinations.txt");
        std::fs::write(&list, "old.invalid\n").unwrap();
        let definition = "schema_version: 1\nname: demo\ndefault_host: old.invalid\ncapabilities:\n  reader:\n    routes: [{methods: [GET], path: /read}]\n  writer:\n    routes: [{methods: [POST], path: /write}]\n";
        let registry = Arc::new(
            crate::services::Registry::from_sources(
                &[("demo.yaml".into(), definition.into())],
                &[],
            )
            .unwrap(),
        );
        let source = r#"
[lists]
destinations='destinations.txt'
[hosts.'$destinations']
service='demo'
egress='allow'
[agents.alice]
agent_id='ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
[agents.alice.services.demo]
capability='reader'
token='provider'
account='agent'
"#;
        let policy = Policy::native_source(source, &path, Some(registry.clone()), 0.).unwrap();
        let token = policy.gateway().unwrap().canonical_gateway()["agent_env"]["alice"]["demo"]
            .as_str()
            .unwrap()
            .to_owned();
        let rules = format!("{source}\n[agents.alice.hosts.'other.invalid']\negress='deny'\n");
        let edited = policy.reload_native_source(&rules, &path).unwrap();
        assert!(
            edited.gateway().unwrap().canonical_gateway()["agent_env"]["alice"]["demo"].as_str()
                == Some(&token)
        );
        assert!(
            edited.baseline.as_ref().unwrap().value["gateway"]
                == *edited.gateway().unwrap().canonical_gateway()
        );
        for changed in [
            source.replace("token='provider'", "token='replacement'"),
            source.replace("capability='reader'", "capability='writer'"),
            source.replace("account='agent'", "account='other'"),
            source.replace(
                "ag-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "ag-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ),
            source.replace("service='demo'", "service='other'"),
            format!(
                "{source}\n[[agents.alice.contract_bindings]]\nservice='demo'\ncapability='reader'\ntemplate='read.v1'\nbound_values={{project='alpha'}}\n"
            ),
        ] {
            let changed = policy.reload_native_source(&changed, &path).unwrap();
            assert!(
                changed.gateway().unwrap().canonical_gateway()["agent_env"]["alice"]["demo"]
                    .as_str()
                    != Some(&token)
            );
        }
        // A TOML datetime and a quoted timestamp can have the same JSON text.
        // Reusing the string binding must not hide the changed source type.
        let quoted = source.replace("account='agent'", "account='2026-01-01T00:00:00Z'");
        let quoted = policy.reload_native_source(&quoted, &path).unwrap();
        let typed = source.replace("account='agent'", "account=2026-01-01T00:00:00Z");
        let typed = quoted.reload_native_source(&typed, &path).unwrap();
        assert!(
            quoted.gateway().unwrap().canonical_gateway()["agent_env"]["alice"]["demo"]
                != typed.gateway().unwrap().canonical_gateway()["agent_env"]["alice"]["demo"]
        );
        std::fs::write(&list, "new.invalid\n").unwrap();
        let changed = policy.reload_native_source(source, &path).unwrap();
        let gateway = changed.gateway().unwrap().canonical_gateway();
        assert!(gateway["agent_env"]["alice"]["demo"].as_str() != Some(&token));
        assert_eq!(gateway["host_map"]["new.invalid"], "demo");
        assert!(gateway["host_map"].get("old.invalid").is_none());
        let revoked = policy.reload_native_source(&source.replace("[agents.alice.services.demo]\ncapability='reader'\ntoken='provider'\naccount='agent'", ""), &path).unwrap();
        assert!(
            revoked.gateway().unwrap().canonical_gateway()["token_map"]
                .as_object()
                .unwrap()
                .is_empty()
        );
        let restored = revoked.reload_native_source(source, &path).unwrap();
        assert!(
            restored.gateway().unwrap().canonical_gateway()["agent_env"]["alice"]["demo"].as_str()
                != Some(&token)
        );
        let catalog = Arc::new(
            crate::services::Registry::from_sources(
                &[("demo.yaml".into(), definition.replace("/read", "/updated"))],
                &[],
            )
            .unwrap(),
        );
        let (changed, _) = Policy::native_source_with_expired_hosts(
            source,
            &path,
            Some(catalog),
            0.,
            Some(&restored),
        )
        .unwrap();
        assert!(
            restored.gateway().unwrap().canonical_gateway()["agent_env"]["alice"]["demo"]
                != changed.gateway().unwrap().canonical_gateway()["agent_env"]["alice"]["demo"]
        );
        let restarted = Policy::native_source(source, &path, Some(registry), 0.).unwrap();
        assert!(
            restarted.gateway().unwrap().canonical_gateway()["agent_env"]["alice"]["demo"].as_str()
                != Some(&token)
        );
    }

    #[test]
    fn native_service_binding_constraint_and_risk_compile_for_the_owned_scope() {
        let definition = json!({"schema_version":1,"name":"demo","default_host":"service.invalid",
            "capabilities":{"reader":{"contract":{"template":"native.read.v1",
                "bindings":{"project":{"source":"operator","type":"string"}},
                "operations":[{"name":"read","request":{"method":"GET","path":"/projects/{project}",
                    "path_params":{"project":{"equals_var":"project"}}}}],
                "enforcement":{"request_shape":"enforced"}}}}});
        let registry = crate::services::Registry::from_sources(
            &[("demo.yaml".into(), definition.to_string())],
            &[],
        )
        .unwrap();
        let source = r#"
[hosts."service.invalid"]
egress="allow"
service="demo"
[agents.alice.services.demo]
capability="reader"
account="owned"
[[agents.alice.contract_bindings]]
service="demo"
capability="reader"
template="native.read.v1"
bound_values={project="alpha"}
grantable_operations=["read"]
[[risk]]
agent="alice"
account="owned"
service="demo"
tactics=["impact"]
decision="allow"
"#;
        let path = Path::new("/owned/policy.toml");
        let policy = Policy::native_source(source, path, Some(Arc::new(registry)), 0.).unwrap();
        let sensor = policy.native_sensor_config().unwrap().unwrap();
        assert_eq!(
            sensor
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<std::collections::BTreeSet<_>>(),
            std::collections::BTreeSet::from([
                "credential_rules",
                "scan_patterns",
                "policy_hash",
                "controls",
                "logging"
            ])
        );
        assert!(!sensor.to_string().contains("contract_bindings"));
        assert_eq!(
            policy.native_view(path).unwrap()["effective"]["agents"]["alice"]["services"]["demo"]["account"],
            "owned"
        );
        let request = super::super::GatewayRequest {
            service: "demo",
            capability: "reader",
            agent: "alice",
            method: "GET",
            path: "/projects/alpha",
        };
        assert_eq!(
            policy.evaluate_gateway_request(request).effect,
            super::super::Effect::Allow
        );
        for denied in [
            super::super::GatewayRequest {
                agent: "bob",
                ..request
            },
            super::super::GatewayRequest {
                path: "/projects/beta",
                ..request
            },
            super::super::GatewayRequest {
                method: "POST",
                ..request
            },
        ] {
            assert_eq!(
                policy.evaluate_gateway_request(denied).effect,
                super::super::Effect::Deny
            );
        }
        let tactics = ["impact".into()];
        let risky = super::super::RiskyRouteRequest {
            service: "demo",
            agent: "alice",
            account: "owned",
            tactics: &tactics,
            enables: &[],
            irreversible: false,
            method: "POST",
            path: "/write",
        };
        assert_eq!(
            policy.evaluate_risky_route(risky).effect,
            super::super::Effect::Allow
        );
        for other in [
            super::super::RiskyRouteRequest {
                agent: "bob",
                ..risky
            },
            super::super::RiskyRouteRequest {
                account: "neighbor",
                ..risky
            },
            super::super::RiskyRouteRequest {
                service: "neighbor",
                ..risky
            },
        ] {
            assert_eq!(
                policy.evaluate_risky_route(other).effect,
                super::super::Effect::Prompt
            );
        }
    }

    #[test]
    fn native_authoring_reuses_precedence_and_ignores_sibling_addon_state() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("policy.toml");
        std::fs::create_dir(directory.path().join("addons.yaml")).unwrap();
        std::fs::write(
            &path,
            "budget=12\n[hosts]\n'*'={egress='deny'}\n'owned.invalid'={egress='allow'}\n[controls.test_context]\ndeclared_ttl=7\n",
        )
        .unwrap();
        let mut policy = Policy::from_native_path(&path).unwrap();
        policy.observe_baseline_files(None).unwrap();
        assert!(!policy.baseline_files_changed().unwrap());
        let request = super::super::NetworkRequest {
            host: "owned.invalid",
            port: Some(80),
            method: "GET",
            path: "/",
            agent: Some("alice"),
        };
        assert_eq!(
            policy
                .evaluate(request, super::super::current_time_ms(), true)
                .unwrap()
                .effect,
            super::super::Effect::Allow
        );
        let denied = super::super::NetworkRequest {
            host: "unlisted.invalid",
            ..request
        };
        assert_eq!(
            policy
                .evaluate(denied, super::super::current_time_ms(), true)
                .unwrap()
                .effect,
            super::super::Effect::Deny
        );
        assert_eq!(
            policy.native_view(&path).unwrap()["effective"]["hosts"]["*"]["egress"],
            "deny"
        );
        assert_eq!(
            policy.native_view(&path).unwrap()["effective"]["controls"]["network"]["action"],
            "block"
        );
        let config_path = directory.path().join("config.toml");
        std::fs::write(&config_path, "").unwrap();
        let mut config = crate::native_config::read(&config_path).unwrap();
        policy.native_controls().unwrap().configure(&mut config);
        assert_eq!(config.test_context_declared_ttl, json!(7));
    }

    #[test]
    fn native_validation_names_replaced_and_invalid_controls() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("policy.toml");
        for (source, expected) in [
            ("[addons.network_guard]\nenabled=false", "addons"),
            ("required=['network_guard']", "required"),
            ("[controls.network_guard]\nenabled=false", "network_guard"),
            ("[controls.network]\naction='allow'", "controls"),
            ("[controls.network]\nenabled='true'", "controls"),
            ("[controls.test_context]\ndeclared_ttl=2.5", "declared_ttl"),
            ("[controls.test_context]\ndeclared_ttl=0", "declared_ttl"),
            ("[agents.alice]\negress='invalid'", "egress"),
            ("[hosts]\n'owned.invalid'={rate=0}", "rate"),
        ] {
            std::fs::write(&path, source).unwrap();
            assert!(
                Policy::from_native_path(&path)
                    .unwrap_err()
                    .to_string()
                    .contains(expected)
            );
        }
    }

    #[test]
    fn internal_credential_fields_explain_supported_authoring() {
        let path = Path::new("/owned/policy.toml");
        for field in ["credential_rules", "credentials"] {
            for value in ["[]", "{}", "'legacy'", "false", "1"] {
                let error = Policy::native_source(&format!("{field} = {value}"), path, None, 0.)
                    .unwrap_err()
                    .to_string();
                assert!(error.contains(&format!("unsupported field '{field}'")));
                assert!(error.contains("use [credential.<name>] with match = ['...']"));
            }
        }
        let policy = Policy::native_source(
            r#"[credential.synthetic-fixture]
match = ['\Afixture-[A-Za-z0-9_-]{20,}\Z']
headers = ["authorization"]
allowed_hosts = ["allowed.invalid"]
"#,
            path,
            None,
            0.,
        )
        .unwrap();
        let sensor = policy.native_sensor_config().unwrap().unwrap();
        assert_eq!(sensor["credential_rules"][0]["name"], "synthetic-fixture");
        assert_eq!(
            sensor["credential_rules"][0]["patterns"],
            json!([r"\Afixture-[A-Za-z0-9_-]{20,}\Z"])
        );
        assert_eq!(
            sensor["credential_rules"][0]["header_names"],
            json!(["authorization"])
        );
        assert_eq!(
            sensor["credential_rules"][0]["allowed_hosts"],
            json!(["allowed.invalid"])
        );
    }
}
