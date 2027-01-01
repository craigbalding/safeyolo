//! Compiled policy evaluation and shared budget state.
//! The proxy composes loaders, managed feeds and delegated run authority.
use indexmap::IndexMap;
use num_bigint::BigInt;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
mod budgets;
pub mod contracts;
mod error;
mod matching;
pub mod values;
pub use budgets::{BudgetResetError, BudgetStatsError};
pub use error::{ErrorKind, PolicyError, Result};
use error::{invalid, unsupported};
use matching::client_matches;
pub use matching::{
    gateway_resource_matches, glob, host_matches, normalize_path, resource_matches,
    split_destination,
};
use values::{boolean, object, positive_integer, string, string_array, string_list};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    Allow,
    Deny,
    Prompt,
    BudgetExceeded,
    /// Raw gateway budget effect; these Python paths do not consume budgets.
    Budget,
}

/// Identifies the first limit to reject the attempted charge. Never carry
/// bucket keys (which may contain destinations or credential types) into diagnostics.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BudgetKind {
    NetworkRequest,
    NetworkConnect,
    CredentialUse,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BudgetScope {
    Global,
    Destination,
    DestinationPort,
    DestinationCredentialType,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
pub struct ExhaustedBudget {
    pub kind: BudgetKind,
    pub scope: BudgetScope,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Decision {
    pub effect: Effect,
    /// The actual authored rule, rather than Python's synthetic simple-rule '*'.
    pub matched_resource: Option<String>,
    pub budget_remaining: Option<u64>,
    #[serde(skip)]
    pub exhausted_budget: Option<ExhaustedBudget>,
}

#[derive(Clone, Copy, Debug)]
pub struct NetworkRequest<'a> {
    pub agent: Option<&'a str>,
    pub host: &'a str,
    pub port: Option<u16>,
    pub method: &'a str,
    pub path: &'a str,
}

#[derive(Clone, Copy, Debug)]
pub struct CredentialRequest<'a> {
    pub credential_type: &'a str,
    pub destination: &'a str,
    pub path: &'a str,
    pub credential_hmac: Option<&'a str>,
}

#[derive(Clone, Copy, Debug)]
pub struct RiskyRouteRequest<'a> {
    pub service: &'a str,
    pub agent: &'a str,
    pub account: &'a str,
    pub tactics: &'a [String],
    pub enables: &'a [String],
    pub irreversible: bool,
    pub method: &'a str,
    pub path: &'a str,
}

#[derive(Clone, Copy, Debug)]
pub struct GatewayRequest<'a> {
    pub service: &'a str,
    pub capability: &'a str,
    pub agent: &'a str,
    pub method: &'a str,
    pub path: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Network,
    Credential,
    RiskyRoute,
    Gateway,
}

#[derive(Clone, Copy, Debug)]
enum RuleEffect {
    Allow,
    Deny,
    Prompt,
    Budget(u64),
}

/// Missing fields retain the defaults used by Condition.matches in Python.
/// Credential evaluation receives agent identity when present; gateway has no path.
#[derive(Default)]
struct Context<'a> {
    now_ms: f64,
    recognized_credential: bool,
    agent: Option<&'a str>,
    port: Option<u16>,
    method: &'a str,
    path: &'a str,
    credential_type: &'a str,
    credential_hmac: &'a str,
    content_type: &'a str,
    tactics: &'a [String],
    enables: &'a [String],
    irreversible: bool,
    account: &'a str,
    service: &'a str,
    capability: &'a str,
}

#[derive(Clone, Debug, Default)]
struct Condition {
    present: bool,
    agent: Option<String>,
    ports: Option<Vec<u16>>,
    methods: Option<Vec<String>>,
    path_prefix: Option<String>,
    credentials: Option<Vec<String>>,
    content_type: Option<String>,
    tactics: Option<Vec<String>>,
    enables: Option<Vec<String>>,
    irreversible: Option<bool>,
    accounts: Option<Vec<String>>,
    service: Option<String>,
    capability: Option<String>,
}

impl Condition {
    fn matches(&self, context: &Context<'_>) -> bool {
        self.agent
            .as_ref()
            .is_none_or(|pattern| glob(context.agent.unwrap_or(""), pattern))
            && self
                .ports
                .as_ref()
                .is_none_or(|ports| context.port.is_some_and(|port| ports.contains(&port)))
            && self.methods.as_ref().is_none_or(|methods| {
                methods.iter().any(|method| {
                    if method.is_ascii() && context.method.is_ascii() {
                        method.eq_ignore_ascii_case(context.method)
                    } else {
                        safeyolo_python_json::text::uppercase(method)
                            == safeyolo_python_json::text::uppercase(context.method)
                    }
                })
            })
            && self
                .path_prefix
                .as_ref()
                .is_none_or(|prefix| context.path.starts_with(prefix))
            && self.credentials.as_ref().is_none_or(|patterns| {
                patterns.iter().any(|pattern| {
                    if let Some(hmac) = pattern.strip_prefix("hmac:") {
                        !context.credential_hmac.is_empty() && context.credential_hmac == hmac
                    } else {
                        client_matches(&format!("{}:x", context.credential_type), pattern)
                    }
                })
            })
            && self
                .content_type
                .as_ref()
                .is_none_or(|value| context.content_type.contains(value))
            && self
                .tactics
                .as_ref()
                .is_none_or(|values| values.iter().any(|value| context.tactics.contains(value)))
            && self
                .enables
                .as_ref()
                .is_none_or(|values| values.iter().any(|value| context.enables.contains(value)))
            && self
                .irreversible
                .is_none_or(|value| context.irreversible == value)
            && self
                .accounts
                .as_ref()
                .is_none_or(|values| values.iter().any(|value| value == context.account))
            && self
                .service
                .as_ref()
                .is_none_or(|pattern| glob(context.service, pattern))
            && self
                .capability
                .as_ref()
                .is_none_or(|pattern| glob(context.capability, pattern))
    }
}

#[derive(Clone, Debug)]
struct Rule {
    active_from_ms: Option<f64>,
    expires_at_ms: Option<f64>,
    unknown_credential_prompt: bool,
    action: Action,
    generated_route: bool,
    resource: String,
    effect: RuleEffect,
    reporting_budget: Option<BigInt>,
    condition: Condition,
    inferred: bool,
}

impl Rule {
    fn active_at(&self, now_ms: f64) -> bool {
        self.active_from_ms.is_none_or(|start| now_ms >= start)
            && self.expires_at_ms.is_none_or(|deadline| now_ms < deadline)
    }
    fn exact(&self) -> bool {
        exact_resource(&self.resource)
    }
    fn simple(&self) -> bool {
        self.exact()
            && !self.condition.present
            && !self.inferred
            && !matches!(self.effect, RuleEffect::Budget(_))
    }
    fn score(&self) -> (i64, bool) {
        specificity_score(
            &self.resource,
            self.condition.present,
            self.condition.ports.is_some(),
        )
    }
}

pub fn exact_resource(resource: &str) -> bool {
    resource
        .strip_suffix("/*")
        .is_some_and(|prefix| !prefix.contains(['/', ':', '*', '?', '[']))
}

pub fn specificity_score(
    resource: &str,
    condition_present: bool,
    port_present: bool,
) -> (i64, bool) {
    let score = if resource == "*" {
        0
    } else {
        resource.chars().count() as i64 * 10 - resource.matches('*').count() as i64 * 50
    };
    (score + if condition_present { 5 } else { 0 }, port_present)
}

/// Concrete controls represented by the native policy query. Other addon
/// configuration remains outside this query's validation and representation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Addon {
    NetworkGuard,
    CredentialGuard,
    CircuitBreaker,
    SseStreaming,
    PatternScanner,
}
impl Addon {
    fn index(self) -> usize {
        match self {
            Self::NetworkGuard => 0,
            Self::CredentialGuard => 1,
            Self::CircuitBreaker => 2,
            Self::SseStreaming => 3,
            Self::PatternScanner => 4,
        }
    }
}
const ADDON_COUNT: usize = 5;
const ADDON_NAMES: [&str; ADDON_COUNT] = [
    "network_guard",
    "credential_guard",
    "circuit_breaker",
    "sse_streaming",
    "pattern_scanner",
];

#[derive(Clone, Default, Debug)]
struct Override {
    active_from_ms: Option<f64>,
    expires_at_ms: Option<f64>,
    pattern: String,
    bypass: [bool; ADDON_COUNT],
    enabled: [Option<bool>; ADDON_COUNT],
}

#[derive(Clone)]
pub struct Evaluation {
    rules: Vec<Rule>,
    global_budget: Option<u64>,
    budgets: Arc<Mutex<IndexMap<String, f64>>>,
    evaluations: Arc<AtomicU64>,
    required: [bool; ADDON_COUNT],
    enabled: [bool; ADDON_COUNT],
    task_enabled: [Option<bool>; ADDON_COUNT],
    domains: IndexMap<String, Vec<Override>>,
    clients: Vec<Override>,
}

impl Evaluation {
    pub fn new(global_budget: Option<u64>) -> Self {
        Self {
            rules: Vec::new(),
            global_budget,
            budgets: Arc::new(Mutex::new(IndexMap::new())),
            evaluations: Arc::new(AtomicU64::new(0)),
            required: [false; ADDON_COUNT],
            enabled: [true; ADDON_COUNT],
            task_enabled: [None; ADDON_COUNT],
            domains: IndexMap::new(),
            clients: Vec::new(),
        }
    }
    /// Reload the rules while retaining the same shared counters.
    pub fn retain_state(&mut self, previous: &Self) {
        self.budgets = previous.budgets.clone();
        self.evaluations = previous.evaluations.clone();
    }
    pub fn permission_count(&self) -> usize {
        self.rules.len()
    }
    /// Activate newly compiled list permissions when their preceding host
    /// entries have all expired. This runs before sorting the permissions.
    pub fn set_permissions_active_from(&mut self, first: usize, active_from_ms: f64) {
        for rule in &mut self.rules[first..] {
            rule.active_from_ms = Some(active_from_ms);
        }
    }
    pub fn global_budget(&self) -> Option<u64> {
        self.global_budget
    }
    pub fn evaluations(&self) -> u64 {
        self.evaluations.load(Ordering::Relaxed)
    }
    pub fn tracker_stats(&self) -> std::result::Result<Value, BudgetStatsError> {
        let budgets = self
            .budgets
            .lock()
            .map_err(|_| BudgetStatsError::Poisoned)?;
        Ok(
            serde_json::json!({"tracked_keys":budgets.len(), "keys":budgets.keys().collect::<Vec<_>>()}),
        )
    }
    pub fn remove_generated_routes(&mut self) {
        self.rules.retain(|rule| !rule.generated_route);
    }
    pub fn sort(&mut self) {
        self.rules
            .sort_by_key(|rule| std::cmp::Reverse(rule.score()));
    }
    /// Compile addon overrides from the validated canonical baseline.
    pub fn configure(&mut self, fields: &Map<String, Value>) -> Result<()> {
        let required = string_array(&fields["required"], "required")?;
        self.required = ADDON_NAMES.map(|name| required.iter().any(|value| value == name));
        self.task_enabled = addon_enabled_values(fields.get("addons"))?;
        self.enabled = self.task_enabled.map(|value| value.unwrap_or(true));
        self.domains = overrides(fields.get("domains"))?
            .into_iter()
            .map(|entry| (entry.pattern.clone(), vec![entry]))
            .collect();
        self.clients = overrides(fields.get("clients"))?;
        self.sort();
        Ok(())
    }
    /// Apply compiled host deadlines to the corresponding addon overrides.
    pub fn set_host_expiry<'a>(&mut self, deadlines: impl Iterator<Item = (&'a str, f64)>) {
        let deadlines: std::collections::HashMap<_, _> = deadlines.collect();
        for entry in self.domains.values_mut().flatten() {
            entry.expires_at_ms = deadlines.get(entry.pattern.as_str()).copied();
        }
    }
    /// Retain the addon settings of a list entry hidden by temporary hosts.
    pub fn push_host_override(
        &mut self,
        pattern: &str,
        fields: &Map<String, Value>,
        active_from_ms: f64,
        expires_at_ms: Option<f64>,
    ) -> Result<()> {
        let mut entry = parse_override(pattern, fields)?;
        entry.active_from_ms = Some(active_from_ms);
        entry.expires_at_ms = expires_at_ms;
        self.domains.entry(pattern.into()).or_default().push(entry);
        Ok(())
    }
    fn active_domains(&self, now_ms: f64) -> impl Iterator<Item = &Override> {
        self.domains.values().filter_map(move |entries| {
            entries.iter().rev().find(|entry| {
                entry.active_from_ms.is_none_or(|start| now_ms >= start)
                    && entry.expires_at_ms.is_none_or(|end| now_ms < end)
            })
        })
    }
    /// Compile one schema-validated permission. `simple` records canonical
    /// extraction; generated and unknown defaults retain their authored origin.
    pub fn push_permission(
        &mut self,
        permission: &Value,
        generated: bool,
        simple: bool,
        unknown_credential_prompt: bool,
        expires_at_ms: Option<f64>,
    ) -> Result<()> {
        let raw = object(permission, "permission")?;
        if simple {
            let action = match raw.get("action").and_then(Value::as_str) {
                Some("network:request") => Action::Network,
                Some("credential:use") => Action::Credential,
                Some("gateway:risky_route") => Action::RiskyRoute,
                Some("gateway:request") => Action::Gateway,
                _ => return Ok(()),
            };
            let effect = match raw
                .get("effect")
                .map(Value::as_str)
                .unwrap_or(Some("allow"))
            {
                Some("allow") => RuleEffect::Allow,
                Some("deny") => RuleEffect::Deny,
                Some("prompt") => RuleEffect::Prompt,
                _ => return Ok(()),
            };
            self.rules.push(Rule {
                active_from_ms: None,
                expires_at_ms,
                unknown_credential_prompt,
                action,
                generated_route: generated,
                resource: raw["resource"]
                    .as_str()
                    .expect("exact string resource")
                    .into(),
                effect,
                reporting_budget: None,
                condition: Condition::default(),
                inferred: false,
            });
            return Ok(());
        }
        let rule = permission.as_object().expect("normalized permission");
        let action = match rule.get("action").and_then(Value::as_str) {
            Some("network:request") => Action::Network,
            Some("credential:use") => Action::Credential,
            Some("gateway:risky_route") => Action::RiskyRoute,
            Some("gateway:request") => Action::Gateway,
            // These accepted actions cannot be requested through this API.
            Some("file:read" | "file:write" | "subprocess:exec") => return Ok(()),
            _ => return Err(invalid("unknown or missing permission action")),
        };
        let resource = string(
            rule.get("resource")
                .ok_or_else(|| invalid("permission needs resource"))?,
            "resource",
        )?
        .to_owned();
        let effect = if rule.get("effect").and_then(Value::as_str) == Some("budget") {
            RuleEffect::Budget(positive_integer(
                rule.get("budget")
                    .ok_or_else(|| invalid("budget effect requires budget"))?,
                "budget",
            )?)
        } else {
            rule.get("effect")
                .map(egress_effect)
                .transpose()?
                .unwrap_or(RuleEffect::Allow)
        };
        let reporting_budget = rule
            .get("budget")
            .filter(|value| !value.is_null())
            .map(|value| {
                value
                    .to_string()
                    .parse::<BigInt>()
                    .expect("normalized permission budget is an integer")
            });
        let inferred = match rule
            .get("tier")
            .map(|value| string(value, "tier"))
            .transpose()?
            .unwrap_or("explicit")
        {
            "explicit" => false,
            "inferred" => true,
            _ => return Err(invalid("invalid permission tier")),
        };
        let mut condition = Condition::default();
        if let Some(value) = rule.get("condition").filter(|value| !value.is_null()) {
            let fields = object(value, "condition")?;
            // Host compilation extracts empty-condition exact rules into
            // simple sets before validation; hand-authored IAM retains them.
            condition.present = true;
            for (key, value) in fields {
                if value.is_null() {
                    continue;
                }
                match key.as_str() {
                    "agent" => condition.agent = Some(string(value, key)?.to_owned()),
                    "method" => condition.methods = Some(string_list(value, key)?),
                    "path_prefix" => condition.path_prefix = Some(string(value, key)?.to_owned()),
                    "port" => {
                        let values = value
                            .as_array()
                            .cloned()
                            .unwrap_or_else(|| vec![value.clone()]);
                        if values.is_empty() {
                            return Err(invalid("port list must not be empty"));
                        }
                        condition.ports = Some(
                            values
                                .iter()
                                .map(|value| {
                                    let port = positive_integer(value, "port")?;
                                    u16::try_from(port)
                                        .map_err(|_| invalid("port must be from 1 to 65535"))
                                })
                                .collect::<Result<Vec<_>>>()?,
                        );
                    }
                    "credential" => condition.credentials = Some(string_list(value, key)?),
                    "content_type" => condition.content_type = Some(string(value, key)?.to_owned()),
                    "tactics" => condition.tactics = Some(string_array(value, key)?),
                    "enables" => condition.enables = Some(string_array(value, key)?),
                    "irreversible" => condition.irreversible = Some(boolean(value, key)?),
                    "account" => condition.accounts = Some(string_list(value, key)?),
                    "service" => condition.service = Some(string(value, key)?.to_owned()),
                    "capability" => condition.capability = Some(string(value, key)?.to_owned()),
                    _ => {
                        return Err(unsupported(format!(
                            "policy condition is not implemented: {key}"
                        )));
                    }
                }
            }
        }
        self.rules.push(Rule {
            active_from_ms: None,
            expires_at_ms,
            unknown_credential_prompt,
            action,
            generated_route: generated,
            resource,
            effect,
            reporting_budget,
            condition,
            inferred,
        });
        Ok(())
    }

    fn matching<'a>(
        &'a self,
        task: Option<&'a Self>,
        action: Action,
        context: &Context<'_>,
        resource: &str,
    ) -> Option<&'a Rule> {
        let task = task.map_or(&[][..], |task| task.rules.as_slice());
        let task_exact = task.iter().any(|rule| {
            rule.active_at(context.now_ms)
                && rule.action == action
                && rule.exact()
                && !rule.simple()
                && rule.resource == resource
        });
        let candidates = || {
            task.iter()
                .chain(self.rules.iter().filter(|rule| {
                    !(task_exact && rule.exact() && !rule.simple() && rule.resource == resource)
                }))
                .filter(|rule| rule.action == action)
                .filter(|rule| rule.active_at(context.now_ms))
                .filter(|rule| !(context.recognized_credential && rule.unknown_credential_prompt))
        };
        let matches = |rule: &&Rule, agent: bool, exact: bool, port_only: bool| {
            !rule.inferred
                && rule.exact() == exact
                && rule.condition.agent.is_some() == agent
                && (!port_only || rule.condition.ports.is_some())
                && (if exact {
                    rule.resource == resource
                } else if action == Action::Gateway {
                    gateway_resource_matches(resource, &rule.resource)
                } else {
                    resource_matches(resource, &rule.resource)
                })
                && rule.condition.matches(context)
        };
        if context.agent.is_some_and(|agent| !agent.is_empty()) {
            if let Some(rule) = candidates().find(|rule| matches(rule, true, true, false)) {
                return Some(rule);
            }
            if let Some(rule) = candidates().find(|rule| matches(rule, true, false, false)) {
                return Some(rule);
            }
        }
        if let Some(rule) = candidates().find(|rule| matches(rule, false, true, true)) {
            return Some(rule);
        }
        for effect in [Effect::Deny, Effect::Prompt, Effect::Allow] {
            if let Some(rule) = candidates().find(|rule| {
                rule.simple() && rule.resource == resource && effect_of(rule.effect) == effect
            }) {
                return Some(rule);
            }
        }
        candidates()
            .find(|rule| !rule.simple() && matches(rule, false, true, false))
            .or_else(|| candidates().find(|rule| matches(rule, false, false, false)))
    }

    pub fn evaluate_with(
        &self,
        request: NetworkRequest<'_>,
        now_ms: f64,
        consume: bool,
        task: Option<&Self>,
        unavailable_list: Option<&str>,
        delegated: impl FnOnce(NetworkRequest<'_>) -> bool,
    ) -> Result<Decision> {
        if request.port == Some(0) {
            return Err(invalid("port must be from 1 to 65535"));
        }
        self.evaluations.fetch_add(1, Ordering::Relaxed);
        if !now_ms.is_finite() {
            return Err(invalid("budget timestamp must be finite"));
        }
        if let Some(name) = unavailable_list {
            return Ok(Decision {
                effect: Effect::Deny,
                matched_resource: Some(format!("${name}")),
                budget_remaining: None,
                exhausted_budget: None,
            });
        }
        let context = Context {
            now_ms,
            agent: request.agent,
            port: request.port,
            method: request.method,
            path: request.path,
            ..Default::default()
        };
        let Some(rule) = self
            .matching(
                task,
                Action::Network,
                &context,
                &format!("{}/*", request.host),
            )
            .or_else(|| self.matching(task, Action::Network, &context, "*"))
        else {
            return Ok(Decision {
                effect: Effect::Deny,
                matched_resource: None,
                budget_remaining: None,
                exhausted_budget: None,
            });
        };
        let delegated = matches!(rule.effect, RuleEffect::Prompt) && delegated(request);
        let decision = Decision {
            effect: if delegated {
                Effect::Allow
            } else {
                effect_of(rule.effect)
            },
            matched_resource: Some(rule.resource.clone()),
            budget_remaining: None,
            exhausted_budget: None,
        };
        if !delegated && !matches!(rule.effect, RuleEffect::Allow | RuleEffect::Budget(_)) {
            return Ok(decision);
        }
        let (action, kind) = if request.method.eq_ignore_ascii_case("CONNECT") {
            ("network:connect", BudgetKind::NetworkConnect)
        } else {
            ("network:request", BudgetKind::NetworkRequest)
        };
        let mut limits = Vec::new();
        if let RuleEffect::Budget(rate) = rule.effect {
            let host = if rule.condition.ports.is_some() {
                let port = request.port.expect("matched port condition");
                if request.host.contains(':') {
                    format!("[{}]:{port}", request.host)
                } else {
                    format!("{}:{port}", request.host)
                }
            } else {
                request.host.to_owned()
            };
            let scope = if rule.condition.ports.is_some() {
                BudgetScope::DestinationPort
            } else {
                BudgetScope::Destination
            };
            limits.push((format!("{action}:{host}"), rate, scope));
        }
        if let Some(rate) = self.effective_network_budget(task) {
            limits.push((format!("{action}:__global__"), rate, BudgetScope::Global));
        }
        self.charge(decision, kind, limits, now_ms, consume)
    }

    fn charge(
        &self,
        mut decision: Decision,
        kind: BudgetKind,
        limits: Vec<(String, u64, BudgetScope)>,
        now_ms: f64,
        consume: bool,
    ) -> Result<Decision> {
        if !now_ms.is_finite() {
            return Err(invalid("budget timestamp must be finite"));
        }
        if limits.is_empty() {
            return Ok(decision);
        }
        let mut budgets = self
            .budgets
            .lock()
            .map_err(|_| invalid("budget state lock poisoned"))?;
        let mut planned = IndexMap::new();
        let mut remaining = u64::MAX;
        for (key, rate, scope) in limits {
            let tat = *planned
                .get(&key)
                .or_else(|| budgets.get(&key))
                .unwrap_or(&now_ms);
            let interval = 60000.0 / rate as f64;
            let burst = (rate / 10).max(1);
            let offset = interval * burst as f64;
            if now_ms < tat - offset {
                decision.effect = Effect::BudgetExceeded;
                decision.budget_remaining = Some(0);
                decision.exhausted_budget = Some(ExhaustedBudget { kind, scope });
                return Ok(decision);
            }
            let new_tat = tat.max(now_ms) + interval;
            let left = ((now_ms - (new_tat - offset)) / interval)
                .trunc()
                .max(0.0)
                .min(burst as f64) as u64;
            remaining = remaining.min(left);
            planned.insert(key, new_tat);
        }
        if consume {
            budgets.extend(planned);
        }
        decision.budget_remaining = Some(remaining);
        Ok(decision)
    }

    pub fn evaluate_credential_with(
        &self,
        request: CredentialRequest<'_>,
        now_ms: f64,
        task: Option<&Self>,
        recognized_credential: bool,
        agent: Option<&str>,
        delegated: impl FnOnce() -> bool,
    ) -> Result<Decision> {
        self.evaluations.fetch_add(1, Ordering::Relaxed);
        if !now_ms.is_finite() {
            return Err(invalid("budget timestamp must be finite"));
        }
        let context = Context {
            now_ms,
            agent,
            recognized_credential,
            credential_type: request.credential_type,
            credential_hmac: request.credential_hmac.unwrap_or(""),
            path: request.path,
            ..Default::default()
        };
        let rule = self
            .matching(
                task,
                Action::Credential,
                &context,
                &format!("{}/*", request.destination),
            )
            .or_else(|| self.matching(task, Action::Credential, &context, "*"));
        let mut decision = raw_decision(
            rule,
            if recognized_credential {
                Effect::Allow
            } else {
                Effect::Prompt
            },
        );
        if decision.effect == Effect::Prompt && delegated() {
            decision.effect = Effect::Allow;
        }
        if let Some(Rule {
            effect: RuleEffect::Budget(rate),
            ..
        }) = rule
        {
            decision.effect = Effect::Allow;
            return self.charge(
                decision,
                BudgetKind::CredentialUse,
                vec![(
                    format!(
                        "credential:use:{}:{}",
                        request.destination, request.credential_type
                    ),
                    *rate,
                    BudgetScope::DestinationCredentialType,
                )],
                now_ms,
                true,
            );
        }
        Ok(decision)
    }

    /// Raw gateway policy effects match the existing PolicyEngine. In particular
    /// Budget is not charged here; the existing PDP maps it to ERROR for risk.
    pub fn evaluate_risky_route(
        &self,
        request: RiskyRouteRequest<'_>,
        task: Option<&Self>,
        now_ms: f64,
    ) -> Decision {
        self.evaluations.fetch_add(1, Ordering::Relaxed);
        let context = Context {
            now_ms,
            service: request.service,
            agent: Some(request.agent),
            account: request.account,
            tactics: request.tactics,
            enables: request.enables,
            irreversible: request.irreversible,
            method: request.method,
            path: request.path,
            ..Default::default()
        };
        raw_decision(
            self.matching(task, Action::RiskyRoute, &context, "*"),
            Effect::Prompt,
        )
    }

    /// Path contributes to the resource only, preserving the shipped missing
    /// path condition context. The existing gateway PDP maps raw Budget to DENY.
    pub fn evaluate_gateway_request(
        &self,
        request: GatewayRequest<'_>,
        task: Option<&Self>,
        now_ms: f64,
    ) -> Decision {
        self.evaluations.fetch_add(1, Ordering::Relaxed);
        let context = Context {
            now_ms,
            service: request.service,
            capability: request.capability,
            agent: Some(request.agent),
            method: request.method,
            ..Default::default()
        };
        raw_decision(
            self.matching(
                task,
                Action::Gateway,
                &context,
                &format!("{}:{}", request.service, request.path),
            ),
            Effect::Deny,
        )
    }

    /// Paths that can change this gateway decision. The effect evaluator uses
    /// these boundaries and calls the ordinary decision function on each
    /// partition; it does not implement another rule precedence order.
    pub fn gateway_path_patterns(
        &self,
        request: GatewayRequest<'_>,
        task: Option<&Self>,
    ) -> (Vec<String>, bool) {
        let context = Context {
            service: request.service,
            capability: request.capability,
            agent: Some(request.agent),
            method: request.method,
            ..Default::default()
        };
        let mut unresolved = false;
        let patterns = task
            .into_iter()
            .flat_map(|task| &task.rules)
            .chain(&self.rules)
            .filter(|rule| {
                rule.action == Action::Gateway && !rule.inferred && rule.condition.matches(&context)
            })
            .filter_map(|rule| {
                if rule.resource == "*" {
                    return Some("/**".into());
                }
                let Some((service, path)) = rule.resource.split_once(':') else {
                    unresolved = true;
                    return None;
                };
                glob(&request.service.to_lowercase(), &service.to_lowercase())
                    .then(|| path.to_owned())
            })
            .collect();
        (patterns, unresolved)
    }

    /// Risk decisions can differ within a route-admitted operation. Include
    /// their prefix boundaries in the effect evaluator's existing partition;
    /// the ordinary risk PDP still decides each cell.
    pub fn risk_path_patterns(&self, task: Option<&Self>) -> Vec<String> {
        task.into_iter()
            .flat_map(|task| &task.rules)
            .chain(&self.rules)
            .filter(|rule| rule.action == Action::RiskyRoute && !rule.inferred)
            .filter_map(|rule| rule.condition.path_prefix.as_ref())
            .map(|prefix| format!("{prefix}**"))
            .collect()
    }

    /// Existing source order: domain bypass, task domain bypass, baseline client
    /// bypass/disable, then baseline/domain/task enabled overrides. This query
    /// never evaluates permissions or consumes a budget.
    pub fn is_addon_enabled(
        &self,
        addon: Addon,
        domain: Option<&str>,
        client: Option<&str>,
        task: Option<&Self>,
        now_ms: f64,
    ) -> bool {
        let index = addon.index();
        let required = self.required[index];
        if let Some(domain) = domain.filter(|domain| !domain.is_empty()) {
            for entry in self.active_domains(now_ms) {
                if host_matches(domain, &entry.pattern) && entry.bypass[index] {
                    return required;
                }
            }
            if let Some(task) = task {
                for entry in task.active_domains(now_ms) {
                    if host_matches(domain, &entry.pattern) && entry.bypass[index] {
                        return required;
                    }
                }
            }
        }
        if let Some(client) = client.filter(|client| !client.is_empty()) {
            for entry in &self.clients {
                if client_matches(client, &entry.pattern)
                    && (entry.bypass[index] || entry.enabled[index] == Some(false))
                {
                    return required;
                }
            }
        }
        let mut enabled = self.enabled[index];
        if let Some(domain) = domain.filter(|domain| !domain.is_empty()) {
            for entry in self.active_domains(now_ms) {
                if host_matches(domain, &entry.pattern)
                    && let Some(value) = entry.enabled[index]
                {
                    enabled = value;
                }
            }
        }
        if let Some(task_enabled) = task.and_then(|task| task.task_enabled[index]) {
            enabled = required || task_enabled;
        }
        enabled
    }
}

fn raw_decision(rule: Option<&Rule>, default: Effect) -> Decision {
    Decision {
        effect: rule.map_or(default, |rule| match rule.effect {
            RuleEffect::Budget(_) => Effect::Budget,
            effect => effect_of(effect),
        }),
        matched_resource: rule.map(|rule| rule.resource.clone()),
        budget_remaining: None,
        exhausted_budget: None,
    }
}

fn effect_of(effect: RuleEffect) -> Effect {
    match effect {
        RuleEffect::Allow | RuleEffect::Budget(_) => Effect::Allow,
        RuleEffect::Deny => Effect::Deny,
        RuleEffect::Prompt => Effect::Prompt,
    }
}

fn egress_effect(value: &Value) -> Result<RuleEffect> {
    match value.as_str() {
        Some("allow") => Ok(RuleEffect::Allow),
        Some("deny") => Ok(RuleEffect::Deny),
        Some("prompt") => Ok(RuleEffect::Prompt),
        _ => Err(invalid("network egress must be allow, deny or prompt")),
    }
}

fn addon_enabled_values(addons: Option<&Value>) -> Result<[Option<bool>; ADDON_COUNT]> {
    let Some(addons) = addons else {
        return Ok([None; ADDON_COUNT]);
    };
    let addons = object(addons, "addons")?;
    let mut values = [None; ADDON_COUNT];
    for (index, name) in ADDON_NAMES.iter().enumerate() {
        if let Some(config) = addons.get(*name) {
            let value = object(config, name)?.get("enabled");
            values[index] = Some(
                value
                    .map(|value| boolean(value, "addon enabled"))
                    .transpose()?
                    .unwrap_or(true),
            );
        }
    }
    Ok(values)
}

fn parse_override(pattern: &str, fields: &Map<String, Value>) -> Result<Override> {
    Ok(Override {
        active_from_ms: None,
        expires_at_ms: None,
        pattern: pattern.into(),
        bypass: fields
            .get("bypass")
            .map(|value| {
                string_array(value, "bypass")
                    .map(|values| ADDON_NAMES.map(|name| values.iter().any(|value| value == name)))
            })
            .transpose()?
            .unwrap_or([false; ADDON_COUNT]),
        enabled: addon_enabled_values(fields.get("addons"))?,
    })
}
fn overrides(value: Option<&Value>) -> Result<Vec<Override>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    object(value, "overrides")?
        .iter()
        .map(|(pattern, value)| parse_override(pattern, object(value, "override")?))
        .collect()
}

#[derive(Clone, Copy)]
pub struct NetworkCondition<'a> {
    pub resource: &'a str,
    pub ports: Option<&'a [u16]>,
    pub methods: Option<&'a [String]>,
    pub path_prefix: Option<&'a str>,
}
impl Evaluation {
    /// Conditions used by the proxy's finite before/after assessment.
    pub fn network_conditions(&self) -> impl Iterator<Item = NetworkCondition<'_>> {
        self.rules
            .iter()
            .filter(|rule| rule.action == Action::Network)
            .map(|rule| NetworkCondition {
                resource: &rule.resource,
                ports: rule.condition.ports.as_deref(),
                methods: rule.condition.methods.as_deref(),
                path_prefix: rule.condition.path_prefix.as_deref(),
            })
    }
}

pub fn validate_egress_effect(value: &Value) -> Result<()> {
    egress_effect(value).map(|_| ())
}

/// Task addon validation precedes compilation of the remaining task document.
pub fn validate_task_addons(addons: Option<&Value>) -> Result<()> {
    addon_enabled_values(addons).map(|_| ())
}

#[cfg(test)]
mod tests;
