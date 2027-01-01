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
pub fn name_control_fields(value: &mut Value) {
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

pub use safeyolo_audit_log::control_label;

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
                    .parse::<num_bigint::BigInt>()
                    .is_ok_and(|value| value > num_bigint::BigInt::from(0))
            })
        {
            return Err(invalid(
                "controls.test_context.declared_ttl must be a positive integer",
            ));
        }
        Ok(())
    }

    pub fn configure(&self, config: &mut crate::Config) {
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
    pub(super) catalogues:
        std::collections::BTreeMap<String, crate::host_execution::CatalogueAdoption>,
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
            None,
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

    pub fn native_source(
        source: &str,
        path: &Path,
        registry: Option<Arc<crate::services::Registry>>,
        now_ms: f64,
    ) -> Result<Self> {
        Self::native_source_with_expired_hosts(source, path, registry, now_ms, None)
            .map(|(policy, _)| policy)
    }

    pub fn native_source_with_expired_hosts(
        source: &str,
        path: &Path,
        registry: Option<Arc<crate::services::Registry>>,
        now_ms: f64,
        previous: Option<&Self>,
    ) -> Result<(Self, super::ExpiredHosts)> {
        Self::native_source_inputs(source, path, registry, now_ms, previous, true, None)
    }

    pub(super) fn native_source_inputs(
        source: &str,
        path: &Path,
        registry: Option<Arc<crate::services::Registry>>,
        now_ms: f64,
        previous: Option<&Self>,
        load_inputs: bool,
        captured_lists: Option<&indexmap::IndexMap<String, super::HostList>>,
    ) -> Result<(Self, super::ExpiredHosts)> {
        let (mut authored, mut timestamps) = super::parse_toml_with_timestamps(source)?;
        validate_authoring(&authored)?;
        let catalogues = crate::host_execution::catalogue_adoptions(&authored)
            .map_err(|error| invalid(format!("host catalogues: {error}")))?;
        let registry = crate::host_execution::catalogue_registry(
            &catalogues,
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
            captured_lists,
        )?;
        policy.native = Some(Snapshot {
            identity_root: path.parent().unwrap_or(Path::new(".")).to_owned(),
            delegations: super::delegation::parse(&authored)?,
            source: Zeroizing::new(source.to_owned()),
            authored,
            catalogues,
            timestamps: authored_timestamps,
            controls,
        });
        policy.baseline_path = Some(path.to_owned());
        Ok((policy, expired))
    }

    pub fn reload_native_source(&self, source: &str, path: &Path) -> Result<Self> {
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
        replacement.evaluation.retain_state(&self.evaluation);
        replacement.task = self.task.clone();
        replacement.invalidate_hash();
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
        if !same(&["service_endpoints"]) {
            return None;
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

    pub fn native_controls(&self) -> Option<&Controls> {
        self.native.as_ref().map(|native| &native.controls)
    }

    pub(crate) fn retain_runtime_state(&mut self, previous: &Self) {
        self.evaluation.retain_state(&previous.evaluation);
        self.task = previous.task.clone();
        self.invalidate_hash();
        if let Some(native) = &previous.native {
            self.set_identity_root(native.identity_root.clone());
        }
    }

    pub fn set_identity_root(&mut self, root: std::path::PathBuf) {
        if let Some(native) = self.native.as_mut() {
            native.identity_root = root;
        }
    }

    /// Host metadata from this published generation, without saved-file or
    /// live-run discovery. Offline administration retains host_agents::list.
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "Consumers migrate in the separate #2096 children."
        )
    )]
    pub fn agent_metadata(
        &self,
        name: &str,
    ) -> std::result::Result<Option<crate::host_agents::Agent>, crate::Error> {
        let native = self.native.as_ref().ok_or("native policy is unavailable")?;
        let Some(fields) = native
            .authored
            .get("agents")
            .and_then(|agents| agents.get(name))
        else {
            return Ok(None);
        };
        if !crate::host_agents::CONFIGURATION_FIELDS
            .iter()
            .any(|key| fields.get(key).is_some())
        {
            return Ok(None);
        }
        // The JSON model records TOML datetimes as strings. Preserve the host
        // parser's field types; lifecycle intentionally accepts that conversion.
        for field in crate::host_agents::CONFIGURATION_FIELDS.iter().copied() {
            if fields.get(field).is_some()
                && !matches!(field, "lifecycle" | "network_slot" | "tailnet_port")
                && native.timestamps.has_under(&["agents", name, field])
            {
                return Err(format!("agent {field} metadata must not be a TOML datetime").into());
            }
        }
        let agent = crate::host_agents::Agent::from_active(name, fields)?;
        if self.evidence_agent_id(name) != Some(agent.id.as_str()) {
            return Err("active agent identity is missing or ambiguous".into());
        }
        Ok(Some(agent))
    }

    /// Host definitions from this activated generation. Policy-only entries
    /// have no host metadata. An ambiguous host identity remains an error.
    pub fn configured_agents(
        &self,
    ) -> std::result::Result<Vec<crate::host_agents::Agent>, crate::Error> {
        let native = self.native.as_ref().ok_or("native policy is unavailable")?;
        native.authored["agents"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(name, _)| self.agent_metadata(name).transpose())
            .collect()
    }

    #[doc(hidden)]
    pub fn scheduled_jobs(
        &self,
    ) -> std::result::Result<
        std::collections::BTreeMap<String, crate::jobs::scheduled::Configuration>,
        crate::Error,
    > {
        let native = self.native.as_ref().ok_or("native policy is unavailable")?;
        native.authored["jobs"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(name, value)| Ok((name.clone(), crate::jobs::scheduled::configuration(value)?)))
            .collect()
    }

    pub fn identity_root(&self) -> Option<&Path> {
        self.native
            .as_ref()
            .map(|native| native.identity_root.as_path())
    }

    pub(crate) fn native_agents(&self) -> Option<(&serde_json::Map<String, Value>, &Path)> {
        let native = self.native.as_ref()?;
        Some((
            native.authored["agents"].as_object()?,
            native.identity_root.as_path(),
        ))
    }

    #[doc(hidden)]
    pub fn source_path(&self) -> Option<&Path> {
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

    pub(crate) fn project_bindings(&self) -> Option<&Value> {
        self.native.as_ref()?.authored.get("project_bindings")
    }

    #[doc(hidden)]
    pub fn host_catalogues(
        &self,
    ) -> Option<&std::collections::BTreeMap<String, crate::host_execution::CatalogueAdoption>> {
        self.native.as_ref().map(|native| &native.catalogues)
    }

    #[doc(hidden)]
    pub fn native_source_text(&self) -> Option<&str> {
        self.native.as_ref().map(|native| native.source.as_str())
    }

    /// Authored selectors and effects of these feed snapshots. Membership itself
    /// is excluded: accepting evidence must not change an approval's authority.
    #[doc(hidden)]
    pub fn signal_list_scope(&self, feeds: &[String]) -> Option<Value> {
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

    pub fn native_view(&self, path: &Path) -> Option<Value> {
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
        Some(
            json!({"effective":effective, "sources":sources, "permission_count":self.evaluation.permission_count()}),
        )
    }

    pub fn host_bindings(
        &self,
    ) -> Result<std::collections::BTreeMap<String, crate::host_execution::gateway::Binding>> {
        match &self.native {
            Some(native) => crate::host_execution::gateway::bindings(&native.authored)
                .map_err(|error| invalid(format!("host bindings: {error}"))),
            None => Ok(Default::default()),
        }
    }

    pub fn native_sensor_config(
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

    #[doc(hidden)]
    pub fn native_list_file_status(&self) -> serde_json::Map<String, Value> {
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
                safeyolo_policy::validate_egress_effect(egress)?;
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
                safeyolo_policy::validate_egress_effect(egress)?;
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
