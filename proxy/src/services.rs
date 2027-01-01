//! Pure service-definition snapshots and gateway route selection. A selection is
//! not authorization to dial: risky-route policy and credential lifecycle still follow.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub mod authoring;
mod catalog;
pub mod docker;
pub mod effects;
pub use catalog::CatalogReload;
pub(crate) use catalog::{CatalogMetadata, ServiceLoadProblem, scan_service_files};
use std::sync::Arc;

use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::{
    Error,
    contracts::{
        BoundValueTypes, ContractBinding, ContractCode, ContractDenial, ContractRequest,
        ContractTemplate, enforce_request_with_timestamps,
    },
    credentials::{Secret, wipe_json},
    policy::{Effect, Policy, TimestampPaths},
};

fn authorization() -> String {
    "Authorization".into()
}
fn bearer() -> String {
    "Bearer".into()
}
fn basic_username() -> String {
    "x-access-token".into()
}
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AuthConfig {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default = "authorization")]
    pub header: String,
    #[serde(default = "bearer")]
    pub scheme: String,
    #[serde(default = "basic_username")]
    pub username: String,
    #[serde(default)]
    pub refresh_on_401: bool,
    #[serde(default)]
    pub allow_http: bool,
}

/// Wrap a synthetic gateway token using the adopted service's authentication.
/// Upstream credential resolution remains inside the proxy.
#[doc(hidden)]
pub fn gateway_token_header(auth: Option<&AuthConfig>, token: &str) -> (String, Secret) {
    use base64::{Engine, engine::general_purpose::STANDARD};

    let value = match auth {
        Some(auth) if auth.kind == "basic" => {
            format!(
                "Basic {}",
                STANDARD.encode(format!("{}:{token}", auth.username))
            )
        }
        Some(auth) if auth.kind != "bearer" => token.to_owned(),
        _ => format!("Bearer {token}"),
    };
    (
        auth.map_or("Authorization", |auth| auth.header.as_str())
            .to_owned(),
        Secret::new(value),
    )
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceEndpoint {
    pub origin: String,
    pub credential: EndpointCredential,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointCredential {
    Inject,
    None,
}

pub(crate) fn canonical_origin(value: &str) -> Result<String, Error> {
    let uri: hyper::Uri = value.parse()?;
    let scheme = uri
        .scheme_str()
        .ok_or("service endpoint requires a scheme")?;
    let default_port = match scheme {
        "https" | "wss" => 443,
        "http" | "ws" => 80,
        _ => return Err("unsupported service endpoint scheme".into()),
    };
    let authority = uri.authority().ok_or("service endpoint requires a host")?;
    if authority.as_str().contains('@') || uri.path_and_query().is_some_and(|p| p.as_str() != "/") {
        return Err(
            "service endpoints require an origin without credentials, path or query".into(),
        );
    }
    let port = crate::config::authority_port(authority, default_port)?;
    if port == 0 {
        return Err("invalid service endpoint port".into());
    }
    let host = uri
        .host()
        .ok_or("service endpoint requires a host")?
        .to_ascii_lowercase();
    Ok(format!("{scheme}://{host}:{port}"))
}

pub fn bind_service_origin(
    document: &mut toml_edit::DocumentMut,
    origin: &str,
    service: &str,
) -> Result<(), Error> {
    let origin = canonical_origin(origin)?;
    let existing = document
        .get("service_endpoints")
        .and_then(toml_edit::Item::as_table_like)
        .and_then(|table| {
            table
                .iter()
                .find(|(key, _)| canonical_origin(key).is_ok_and(|key| key == origin))
        });
    if let Some((_, value)) = existing {
        if value.as_str() != Some(service) {
            return Err("service origin is already assigned to another service".into());
        }
    } else {
        document["service_endpoints"][&origin] = toml_edit::value(service);
    }
    Ok(())
}

/// Return the ordered, deduplicated capabilities configured on
/// `[agents.<agent>.services.<service>]` in a mutable `policy.toml` document.
pub fn existing_service_capabilities(
    document: &toml_edit::DocumentMut,
    agent: &str,
    service: &str,
) -> Vec<String> {
    let Some(entry) = document
        .get("agents")
        .and_then(toml_edit::Item::as_table_like)
        .and_then(|agents| agents.get(agent))
        .and_then(toml_edit::Item::as_table_like)
        .and_then(|agent_tbl| agent_tbl.get("services"))
        .and_then(toml_edit::Item::as_table_like)
        .and_then(|services| services.get(service))
        .and_then(toml_edit::Item::as_table_like)
    else {
        return Vec::new();
    };
    let mut caps = Vec::new();
    if let Some(primary) = entry.get("capability").and_then(toml_edit::Item::as_str)
        && !primary.is_empty()
    {
        caps.push(primary.to_owned());
    }
    if let Some(list) = entry
        .get("capabilities")
        .and_then(toml_edit::Item::as_array)
    {
        for item in list.iter().filter_map(toml_edit::Value::as_str) {
            if !item.is_empty() && !caps.iter().any(|existing| existing == item) {
                caps.push(item.to_owned());
            }
        }
    }
    caps
}

/// True if `[agents.<agent>.services.<service>]` in a mutable `policy.toml`
/// document carries a timed (`expires_at`) or work-scoped (`work_binding`) lifetime.
pub fn service_entry_is_ephemeral(
    document: &toml_edit::DocumentMut,
    agent: &str,
    service: &str,
) -> bool {
    document
        .get("agents")
        .and_then(toml_edit::Item::as_table_like)
        .and_then(|agents| agents.get(agent))
        .and_then(toml_edit::Item::as_table_like)
        .and_then(|agent_tbl| agent_tbl.get("services"))
        .and_then(toml_edit::Item::as_table_like)
        .and_then(|services| services.get(service))
        .and_then(toml_edit::Item::as_table_like)
        .is_some_and(|entry| {
            entry.get("expires_at").is_some() || entry.get("work_binding").is_some()
        })
}

/// Add `capability` to `[agents.<agent>.services.<service>]`, preserving any
/// existing standing (non-ephemeral) capabilities on that service entry and
/// binding endpoints/host. Ephemeral/expired entries are replaced cleanly so
/// expired capabilities are never resurrected and stale expiries are never inherited.
#[allow(clippy::too_many_arguments)]
pub fn add_service_capability_to_document(
    document: &mut toml_edit::DocumentMut,
    agent: &str,
    service: &str,
    capability: &str,
    credential: &str,
    account: &str,
    host: &str,
    endpoints: Option<&Map<String, Value>>,
) -> Result<Vec<String>, Error> {
    let ephemeral = service_entry_is_ephemeral(document, agent, service);
    let mut caps = if ephemeral {
        Vec::new()
    } else {
        existing_service_capabilities(document, agent, service)
    };
    if !caps.iter().any(|existing| existing == capability) {
        caps.push(capability.to_owned());
    }
    let primary = caps
        .first()
        .map(String::as_str)
        .unwrap_or(capability)
        .to_owned();
    document["agents"][agent]["services"][service]["capability"] = toml_edit::value(&primary);
    if caps.len() > 1 {
        let mut array = toml_edit::Array::new();
        for cap in &caps {
            array.push(cap.as_str());
        }
        document["agents"][agent]["services"][service]["capabilities"] = toml_edit::value(array);
    } else if let Some(fields) = document["agents"][agent]["services"][service].as_table_like_mut()
    {
        fields.remove("capabilities");
    }
    if ephemeral
        && let Some(fields) = document["agents"][agent]["services"][service].as_table_like_mut()
    {
        fields.remove("expires_at");
        fields.remove("work_binding");
        if credential.is_empty() {
            fields.remove("token");
        }
    }
    let has_account = document["agents"][agent]["services"][service]
        .as_table_like()
        .and_then(|t| t.get("account"))
        .and_then(toml_edit::Item::as_str)
        .is_some_and(|a| !a.is_empty());
    if !has_account || !account.is_empty() {
        document["agents"][agent]["services"][service]["account"] =
            toml_edit::value(if account.is_empty() { "agent" } else { account });
    }
    if !credential.is_empty() {
        document["agents"][agent]["services"][service]["token"] = toml_edit::value(credential);
    }
    if let Some(endpoints) = endpoints
        && !endpoints.is_empty()
    {
        for endpoint in endpoints.values() {
            let origin = endpoint["origin"]
                .as_str()
                .ok_or("service origin unavailable")?;
            bind_service_origin(document, origin, service)?;
        }
    } else if !host.is_empty() {
        document["hosts"][host]["service"] = toml_edit::value(service);
    }
    Ok(caps)
}

#[derive(Clone, Debug)]
pub struct CapabilityRoute {
    pub endpoint: Option<String>,
    pub methods: Vec<String>,
    pub path: String,
}
#[derive(Clone, Debug, Default)]
pub struct Capability {
    pub name: String,
    pub routes: Vec<CapabilityRoute>,
    pub contract: Option<ContractTemplate>,
    pub docker_access: Option<docker::DockerAccess>,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct RiskyRoute {
    pub path: String,
    pub methods: Vec<String>,
    pub description: String,
    pub tactics: Vec<String>,
    pub enables: Vec<String>,
    pub irreversible: bool,
    pub group: Option<String>,
}
impl RiskyRoute {
    pub fn matches(&self, method: &str, path: &str) -> bool {
        method_matches(method, &self.methods) && gateway_resource_matches(path, &self.path)
    }
}
#[derive(Clone, Debug)]
pub struct ServiceDefinition {
    pub name: String,
    pub default_host: String,
    pub endpoints: BTreeMap<String, ServiceEndpoint>,
    pub github_git: bool,
    pub auth: Option<AuthConfig>,
    /// Fixed Docker Engine endpoint; every request to it requires the gateway.
    pub docker: Option<docker::DockerEndpoint>,
    pub capabilities: BTreeMap<String, Capability>,
    pub risky_routes: Vec<RiskyRoute>,
    /// Authored possibilities and evidence, separate from route authorization.
    pub effect_model: Option<effects::EffectModel>,
    /// Original definition includes descriptive and declared response/state fields.
    pub raw: Value,
}
impl ServiceDefinition {
    pub fn endpoints_for(&self, capability: &Capability) -> BTreeMap<&String, &ServiceEndpoint> {
        if capability.contract.is_some() && self.endpoints.len() == 1 {
            return self.endpoints.iter().collect();
        }
        capability
            .routes
            .iter()
            .filter_map(|route| {
                let name = route.endpoint.as_ref()?;
                self.endpoints.get_key_value(name)
            })
            .collect()
    }

    pub fn requires_credential(&self, capability: &Capability) -> bool {
        if self.endpoints.is_empty() {
            self.auth.is_some()
        } else {
            self.endpoints_for(capability)
                .values()
                .any(|endpoint| endpoint.credential == EndpointCredential::Inject)
        }
    }

    pub(crate) fn capability_schema() -> Value {
        json!({"type": "object", "description": "Dynamic service syntax is uncharacterised; use the owning parser.", "x-scope": "Local service definition and its named capabilities", "x-lifetime": "Installed service revision and current policy/bindings", "x-effects": "Define accepted routes, contract operations, credentials and declared effects. Loading a definition grants no service access.", "x-dependencies": "Current service parser, registry, authorization, contracts, credentials and network policy; upstream readiness is separate", "x-gaps": "Dynamic service syntax is uncharacterised here. Configured definitions, hidden bindings and effects are not disclosed by generic discovery."})
    }

    pub fn from_yaml(source: &str) -> Result<Self, Error> {
        let raw = crate::policy::parse_yaml(source)?;
        Self::from_value(raw)
    }
    pub fn from_value(raw: Value) -> Result<Self, Error> {
        let object = raw
            .as_object()
            .ok_or("service definition must be a mapping")?;
        if object.get("schema_version") != Some(&Value::from(1)) {
            return Err("Unsupported service schema_version (expected 1)".into());
        }
        let mut endpoints: BTreeMap<String, ServiceEndpoint> = object
            .get("endpoints")
            .cloned()
            .map(serde_json::from_value)
            .transpose()?
            .unwrap_or_default();
        if object.contains_key("endpoints")
            && (endpoints.is_empty() || object.contains_key("default_host"))
        {
            return Err(
                "explicit service endpoints must be nonempty and cannot use default_host".into(),
            );
        }
        let mut origins = std::collections::BTreeSet::new();
        for endpoint in endpoints.values_mut() {
            endpoint.origin = canonical_origin(&endpoint.origin)?;
            if !origins.insert(endpoint.origin.clone()) {
                return Err("service endpoint origins must be distinct".into());
            }
        }
        let name = required_string(object, "name")?;
        let mut default_host = string(object, "default_host", "")?;
        if endpoints.len() == 1 {
            let uri: hyper::Uri = endpoints.values().next().unwrap().origin.parse()?;
            default_host = uri.host().unwrap_or_default().into();
        }
        let github_git = object.get("github_git").map_or(Ok(false), |value| {
            value.as_bool().ok_or("github_git must be a boolean")
        })?;
        let auth: Option<AuthConfig> = object
            .get("auth")
            .cloned()
            .map(serde_json::from_value)
            .transpose()?;
        if let Some(auth) = auth.as_ref().filter(|auth| auth.kind == "basic")
            && (auth.username.is_empty() || auth.username.contains([':', '\r', '\n']))
        {
            return Err(
                "Basic authentication requires a nonempty username without colon or newlines"
                    .into(),
            );
        }
        if endpoints
            .values()
            .any(|endpoint| endpoint.credential == EndpointCredential::Inject)
            && auth.is_none()
        {
            return Err("a credential-injecting endpoint requires service authentication".into());
        }
        if endpoints.values().any(|endpoint| {
            endpoint.credential == EndpointCredential::Inject
                && !(endpoint.origin.starts_with("https://")
                    || endpoint.origin.starts_with("wss://"))
        }) && !auth.as_ref().is_some_and(|auth| auth.allow_http)
        {
            return Err(
                "credential injection on an unencrypted endpoint requires allow_http".into(),
            );
        }
        let docker = object
            .get("docker")
            .cloned()
            .map(serde_json::from_value)
            .transpose()?;
        let mut capabilities = BTreeMap::new();
        if let Some(raw_caps) = object.get("capabilities") {
            for (name, raw_cap) in raw_caps
                .as_object()
                .ok_or("capabilities must be a mapping")?
            {
                let cap = raw_cap.as_object().ok_or("capability must be a mapping")?;
                let mut routes = Vec::new();
                for route in array(cap.get("routes"))? {
                    let route = route.as_object().ok_or("route must be a mapping")?;
                    let endpoint = route
                        .get("endpoint")
                        .map(|value| {
                            value
                                .as_str()
                                .filter(|name| endpoints.contains_key(*name))
                                .map(str::to_owned)
                                .ok_or("route names an unknown service endpoint")
                        })
                        .transpose()?;
                    if !endpoints.is_empty() && endpoint.is_none() {
                        return Err("routes must name a service endpoint".into());
                    }
                    routes.push(CapabilityRoute {
                        endpoint,
                        methods: methods(route.get("methods").ok_or("route methods required")?)?,
                        path: required_string(route, "path")?,
                    });
                }
                let contract: Option<ContractTemplate> = cap
                    .get("contract")
                    .cloned()
                    .map(serde_json::from_value)
                    .transpose()?;
                let docker_access = cap
                    .get("docker_access")
                    .cloned()
                    .map(serde_json::from_value)
                    .transpose()?;
                if let Some(contract) = &contract {
                    contract.validate()?;
                }
                capabilities.insert(
                    name.clone(),
                    Capability {
                        name: name.clone(),
                        routes,
                        contract,
                        docker_access,
                    },
                );
            }
        }
        let mut risky_routes = Vec::new();
        for entry in array(object.get("risky_routes"))? {
            let entry = entry.as_object().ok_or("risky route must be a mapping")?;
            if entry.contains_key("group") {
                for route in array(entry.get("routes"))? {
                    risky_routes.push(risky_route(
                        route.as_object().ok_or("risky route must be a mapping")?,
                        Some(entry),
                    )?);
                }
            } else {
                risky_routes.push(risky_route(entry, None)?);
            }
        }
        let effect_model = object
            .get("effect_model")
            .cloned()
            .map(serde_json::from_value)
            .transpose()?;
        let service = Self {
            name,
            default_host,
            endpoints,
            github_git,
            auth,
            docker,
            capabilities,
            risky_routes,
            effect_model,
            raw,
        };
        if let Some(endpoint) = &service.docker {
            for capability in service.capabilities.values() {
                capability
                    .docker_access
                    .as_ref()
                    .ok_or("Docker capabilities require explicit docker_access")?
                    .validate(endpoint.execution_boundary)?;
            }
        } else if service
            .capabilities
            .values()
            .any(|capability| capability.docker_access.is_some())
        {
            return Err("docker_access requires a Docker endpoint".into());
        }
        if let Some(model) = &service.effect_model {
            model.validate(&service)?;
        }
        Ok(service)
    }
}
fn array(value: Option<&Value>) -> Result<&[Value], Error> {
    match value {
        None => Ok(&[]),
        Some(Value::Array(value)) => Ok(value),
        _ => Err("expected a list".into()),
    }
}
fn required_string(map: &Map<String, Value>, key: &str) -> Result<String, Error> {
    map.get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("{key} must be a string").into())
}
fn string(map: &Map<String, Value>, key: &str, default: &str) -> Result<String, Error> {
    if map.contains_key(key) {
        required_string(map, key)
    } else {
        Ok(default.into())
    }
}
fn methods(value: &Value) -> Result<Vec<String>, Error> {
    match value {
        Value::String(value) => Ok(vec![value.to_uppercase()]),
        Value::Array(values) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_uppercase)
                    .ok_or_else(|| "method must be a string".into())
            })
            .collect(),
        _ => Err("methods must be a string or list".into()),
    }
}
fn risky_route(
    route: &Map<String, Value>,
    group: Option<&Map<String, Value>>,
) -> Result<RiskyRoute, Error> {
    let empty = Map::new();
    let group = group.unwrap_or(&empty);
    let merged = |key| -> Result<Vec<String>, Error> {
        let mut values = Vec::new();
        for value in array(group.get(key))?.iter().chain(array(route.get(key))?) {
            let value = value
                .as_str()
                .ok_or("risk signal must be a string")?
                .to_owned();
            if !values.contains(&value) {
                values.push(value);
            }
        }
        Ok(values)
    };
    Ok(RiskyRoute {
        path: required_string(route, "path")?,
        methods: methods(route.get("methods").unwrap_or(&Value::String("*".into())))?,
        description: string(route, "description", &string(group, "description", "")?)?,
        tactics: merged("tactics")?,
        enables: merged("enables")?,
        irreversible: route
            .get("irreversible")
            .or_else(|| group.get("irreversible"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
        group: group
            .get("group")
            .and_then(Value::as_str)
            .map(str::to_owned),
    })
}

/// A complete immutable candidate. Callers replace their live snapshot only after
/// construction succeeds; builtin documents load before user overrides.
#[derive(Clone, Debug, Default)]
pub struct Registry {
    pub services: BTreeMap<String, ServiceDefinition>,
    pub source_by_service: BTreeMap<String, String>,
    order: Vec<String>,
}
impl Registry {
    pub(crate) fn replace_host_catalogues(
        &self,
        catalogues: &[(String, Vec<Value>)],
    ) -> Result<Self, Error> {
        let mut next = self.clone();
        let owned: Vec<_> = next
            .source_by_service
            .iter()
            .filter(|(_, source)| source.starts_with("host-catalogue:"))
            .map(|(name, _)| name.clone())
            .collect();
        for name in owned {
            next.services.remove(&name);
            next.source_by_service.remove(&name);
            next.order.retain(|n| *n != name);
        }
        for (catalogue, definitions) in catalogues {
            for definition in definitions {
                let service = ServiceDefinition::from_value(definition.clone())?;
                if next.services.contains_key(&service.name) {
                    return Err(format!(
                        "host catalogue would replace independently owned service {}",
                        service.name
                    )
                    .into());
                }
                next.order.push(service.name.clone());
                next.source_by_service
                    .insert(service.name.clone(), format!("host-catalogue:{catalogue}"));
                next.services.insert(service.name.clone(), service);
            }
        }
        Ok(next)
    }

    /// Construct one strict catalog candidate. Only top-level `*.yaml`
    /// entries participate; user definitions replace builtin definitions.
    pub fn from_directories(builtin: &Path, user: &Path) -> Result<Self, Error> {
        Self::load_directories(builtin, user, &mut |_| {})?
            .result
            .map_err(|error| Box::new(error) as Error)
    }

    /// The agent-visible catalog contains description fields only. Authorized
    /// service names are borrowed separately from any secret-bearing bindings.
    pub fn available_services(&self, authorized: &BTreeSet<&str>) -> Value {
        Value::Array(
            self.order
                .iter()
                .filter(|name| !authorized.contains(name.as_str()))
                .filter_map(|name| {
                    let service = self.services.get(name)?;
                    let capabilities = service
                        .raw
                        .get("capabilities")
                        .and_then(Value::as_object)
                        .map(|caps| {
                            caps.iter()
                                .map(|(name, cap)| {
                                    let mut value = Map::new();
                                    value.insert("name".into(), name.clone().into());
                                    value.insert(
                                        "description".into(),
                                        cap.get("description")
                                            .cloned()
                                            .unwrap_or_else(|| "".into()),
                                    );
                                    Value::Object(value)
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let mut value = Map::new();
                    value.insert("name".into(), service.name.clone().into());
                    value.insert(
                        "description".into(),
                        service
                            .raw
                            .get("description")
                            .cloned()
                            .unwrap_or_else(|| "".into()),
                    );
                    value.insert("capabilities".into(), Value::Array(capabilities));
                    Some(Value::Object(value))
                })
                .collect(),
        )
    }

    /// Inputs identify source filenames and YAML contents. Duplicate service names
    /// within one source reject the candidate. A user definition overrides a builtin.
    pub fn from_sources(
        builtin: &[(String, String)],
        user: &[(String, String)],
    ) -> Result<Self, Error> {
        let mut registry = Self::default();
        for source in [builtin, user] {
            let mut names = BTreeSet::new();
            let mut documents: Vec<_> = source.iter().collect();
            documents.sort_by(|left, right| left.0.cmp(&right.0));
            for (filename, contents) in documents {
                let service = ServiceDefinition::from_yaml(contents)?;
                if !names.insert(service.name.clone()) {
                    return Err(
                        format!("Duplicate service name in source: {}", service.name).into(),
                    );
                }
                registry
                    .source_by_service
                    .insert(service.name.clone(), filename.clone());
                if !registry.services.contains_key(&service.name) {
                    registry.order.push(service.name.clone());
                }
                registry.services.insert(service.name.clone(), service);
            }
        }
        Ok(registry)
    }
}

/// Source-representable view errors are distinct from a native representation
/// gap. Neither category exposes a binding, token, schema value or error text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceViewError {
    Type,
    Compatibility,
}
impl std::fmt::Display for ServiceViewError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Type => "service view type error",
            Self::Compatibility => "service view unavailable",
        })
    }
}
impl std::error::Error for ServiceViewError {}

pub type HostMap = BTreeMap<String, String>;
/// Gateway token and non-secret vault selection reference. Never emit
/// token-bearing bindings in diagnostics; this type intentionally omits Debug.
#[derive(Clone, Deserialize)]
pub struct TokenBinding {
    #[serde(deserialize_with = "deserialize_token")]
    pub token: Secret,
    #[serde(deserialize_with = "deserialize_field")]
    pub agent: Value,
    #[serde(deserialize_with = "deserialize_field")]
    pub service: Value,
    #[serde(deserialize_with = "deserialize_field")]
    pub capability: Value,
    #[serde(default)]
    pub extra_capabilities: Vec<String>,
    #[serde(deserialize_with = "deserialize_field")]
    pub vault_token: Value,
    #[serde(default, deserialize_with = "deserialize_field")]
    pub account: Value,
}
impl TokenBinding {
    /// All active capability names granted by this token binding (primary first, deduplicated).
    pub fn capabilities(&self) -> Vec<&str> {
        let mut caps = Vec::new();
        if let Some(primary) = self.capability.as_str().filter(|s| !s.is_empty()) {
            caps.push(primary);
        }
        for extra in &self.extra_capabilities {
            if !extra.is_empty() && !caps.contains(&extra.as_str()) {
                caps.push(extra.as_str());
            }
        }
        caps
    }

    pub fn authorizes_capability(&self, name: &str) -> bool {
        self.capabilities().contains(&name)
    }
}
impl Drop for TokenBinding {
    fn drop(&mut self) {
        for field in [
            &mut self.agent,
            &mut self.service,
            &mut self.capability,
            &mut self.vault_token,
            &mut self.account,
        ] {
            wipe_json(field);
        }
    }
}
fn deserialize_token<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Secret, D::Error> {
    String::deserialize(deserializer).map(Secret::new)
}
fn deserialize_field<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Value, D::Error> {
    let raw = Box::<serde_json::value::RawValue>::deserialize(deserializer)?;
    crate::policy::parse_json(raw.get(), false).map_err(serde::de::Error::custom)
}

/// The accepted gateway configuration, its active tokens and routes are one
/// immutable load candidate. The Policy loader owns publication. In particular,
/// an empty candidate revokes every previous token (source defect D43).
///
/// Token-bearing state deliberately has neither Debug nor Serialize. Authorized
/// API/provisioning callers use the explicit secret-returning views below.
pub struct GatewaySnapshot {
    registry: Option<Arc<Registry>>,
    /// A same-named configured agent selects the sandbox transport even when stopped.
    agents: BTreeMap<String, Option<String>>,
    tokens: Vec<TokenBinding>,
    hosts: HostMap,
    contracts: Vec<ContractBinding>,
    delegated_contracts: Vec<(ContractBinding, crate::policy::delegation::IssuedAccess)>,
    contract_issues: ContractIssues,
    routes: Vec<CompiledRoute>,
    canonical: Value,
    token_issue: Option<GatewayCompatibility>,
    canonical_timestamps: TimestampPaths,
    token_timestamps: Vec<TokenTimestamps>,
    coord_db_path: Option<std::path::PathBuf>,
}
#[derive(Clone, Copy, Default)]
struct TokenTimestamps {
    delegated: bool,
    token: bool,
    agent: bool,
    service: bool,
    capability: bool,
    vault_token: bool,
    account: bool,
    view_non_json: bool,
}
struct GatewayJson(Value);
impl Drop for GatewayJson {
    fn drop(&mut self) {
        wipe_json(&mut self.0);
    }
}
impl Drop for GatewaySnapshot {
    fn drop(&mut self) {
        wipe_json(&mut self.canonical);
    }
}
fn token_entry_authorizes_capability(entry: &Value, capability: &str) -> bool {
    entry["capability"] == capability
        || entry
            .get("capabilities")
            .and_then(Value::as_array)
            .is_some_and(|caps| caps.iter().any(|cap| cap == capability))
}

impl GatewaySnapshot {
    pub(crate) fn tokens(&self) -> &[TokenBinding] {
        &self.tokens
    }

    pub(crate) fn contracts(&self) -> &[ContractBinding] {
        &self.contracts
    }

    pub(crate) fn delegated_contracts(
        &self,
    ) -> &[(ContractBinding, crate::policy::delegation::IssuedAccess)] {
        &self.delegated_contracts
    }

    /// True if `agent` already has a saved active contract binding for `(service, capability, template)`.
    pub fn has_active_contract_binding(
        &self,
        agent: &str,
        service: &str,
        capability: &str,
        template: &str,
    ) -> bool {
        self.contracts.iter().any(|binding| {
            binding.agent == agent
                && binding.service == service
                && binding.capability == capability
                && binding.template == template
                && !binding.grantable_operations.is_empty()
        })
    }

    /// All currently active non-expired standing capabilities authorized for `(agent, service)`.
    /// Delegated run-scoped `service_grants` tokens are excluded.
    pub fn agent_authorized_capabilities(&self, agent: &str, service: &str) -> Vec<String> {
        let mut caps = Vec::new();
        for binding in self
            .tokens
            .iter()
            .filter(|b| b.agent == agent && b.service == service)
        {
            let key = binding.token.expose_secret();
            let entry = &self.canonical["token_map"][key];
            if entry.get("delegated").is_some()
                || entry["expires_at"]
                    .as_str()
                    .is_some_and(|exp| crate::policy::delegation::expired(Some(exp)))
                || !self.token_work_binding_active(key)
            {
                continue;
            }
            for cap in binding.capabilities() {
                if !caps.iter().any(|existing| existing == cap) {
                    caps.push(cap.to_owned());
                }
            }
        }
        caps
    }

    /// True if `(agent, service)` has an active standing token carrying a timed
    /// (`expires_at`) or work-scoped (`work_binding`) lifetime.
    pub fn service_entry_is_ephemeral(&self, agent: &str, service: &str) -> bool {
        self.tokens
            .iter()
            .filter(|b| b.agent == agent && b.service == service)
            .any(|binding| {
                let entry = &self.canonical["token_map"][binding.token.expose_secret()];
                entry.get("delegated").is_none()
                    && (entry
                        .get("expires_at")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.is_empty())
                        || entry.get("work_binding").is_some_and(|v| !v.is_null()))
            })
    }

    pub(crate) fn token_is_active(
        &self,
        policy: &crate::policy::Policy,
        agent: &str,
        service: &str,
        capability: &str,
    ) -> bool {
        self.canonical["token_map"]
            .as_object()
            .into_iter()
            .flat_map(|tokens| tokens.values())
            .any(|entry| {
                entry["agent"] == agent
                    && entry["service"] == service
                    && token_entry_authorizes_capability(entry, capability)
                    && entry
                        .get("expires_at")
                        .and_then(Value::as_str)
                        .is_none_or(|exp| !crate::policy::delegation::expired(Some(exp)))
                    && entry.get("work_binding").is_none_or(|raw| {
                        serde_json::from_value::<crate::coord_rooms::work::WorkBinding>(raw.clone())
                            .is_ok_and(|binding| binding.is_active(policy))
                    })
                    && entry.get("delegated").is_none_or(|encoded| {
                        encoded.as_str().is_some_and(|encoded| {
                            serde_json::from_str::<crate::policy::delegation::IssuedAccess>(encoded)
                                .is_ok_and(|issued| issued.active(policy))
                        })
                    })
            })
    }

    pub(crate) fn work_binding_is_active(
        &self,
        binding: &crate::coord_rooms::work::WorkBinding,
    ) -> bool {
        let Some(db_path) = &self.coord_db_path else {
            return false;
        };
        binding.is_active_at_db(db_path, crate::coord_rooms::now())
    }

    pub(crate) fn token_work_binding_active(&self, token_key: &str) -> bool {
        let Some(raw) = self.canonical["token_map"][token_key]
            .get("work_binding")
            .filter(|value| !value.is_null())
        else {
            return true;
        };
        serde_json::from_value::<crate::coord_rooms::work::WorkBinding>(raw.clone())
            .ok()
            .is_some_and(|binding| self.work_binding_is_active(&binding))
    }

    /// Consume the same normalized, expiry-pruned and list-expanded document as
    /// Policy. IAM gateway objects retain their supplied tokens and extra fields;
    /// host-format documents mint exactly once here, including without a registry.
    pub fn from_document(
        document: &Map<String, Value>,
        host_centric: bool,
        registry: Option<Arc<Registry>>,
    ) -> Result<Self, Error> {
        Self::from_typed_document(
            document,
            host_centric,
            registry,
            &TimestampPaths::default(),
            None,
        )
    }
    pub(crate) fn from_typed_document(
        document: &Map<String, Value>,
        host_centric: bool,
        registry: Option<Arc<Registry>>,
        timestamps: &TimestampPaths,
        base_dir: Option<&Path>,
    ) -> Result<Self, Error> {
        let (canonical, canonical_timestamps) = if host_centric {
            compile_gateway_document(document, timestamps)?
        } else {
            (
                document
                    .get("gateway")
                    .cloned()
                    .unwrap_or_else(|| Value::Object(Map::new())),
                timestamps.projected(&["gateway"]),
            )
        };
        // Construct the wiping owner before validating any token-bearing data.
        let mut snapshot = Self {
            registry,
            agents: document
                .get("agents")
                .and_then(Value::as_object)
                .map(|agents| {
                    agents
                        .iter()
                        .map(|(name, config)| {
                            (
                                name.clone(),
                                config
                                    .get("agent_id")
                                    .and_then(Value::as_str)
                                    .filter(|id| !id.is_empty())
                                    .map(str::to_owned),
                            )
                        })
                        .collect()
                })
                .unwrap_or_default(),
            tokens: Vec::new(),
            hosts: HostMap::new(),
            contracts: Vec::new(),
            delegated_contracts: Vec::new(),
            contract_issues: ContractIssues::default(),
            routes: Vec::new(),
            canonical,
            token_issue: None,
            canonical_timestamps,
            token_timestamps: Vec::new(),
            coord_db_path: base_dir
                .map(crate::coord_rooms::work::grant_binding::coord_db_path_for_root),
        };
        let gateway = snapshot
            .canonical
            .as_object()
            .ok_or("gateway must be an object")?;
        if let Some(raw_hosts) = gateway.get("host_map").and_then(Value::as_object) {
            for (host, service) in raw_hosts {
                if snapshot
                    .canonical_timestamps
                    .value_at(&["host_map", host])
                    .is_none()
                    && snapshot
                        .canonical_timestamps
                        .key_at(&["host_map", host])
                        .is_none()
                    && let Some(service) = service.as_str()
                {
                    snapshot.hosts.insert(host.clone(), service.into());
                }
            }
        }
        if let Some(raw_tokens) = gateway.get("token_map") {
            if let Some(raw_tokens) = raw_tokens.as_object() {
                for (token, raw) in raw_tokens {
                    let Some(raw) = raw.as_object().filter(|raw| {
                        ["agent", "service", "token"]
                            .iter()
                            .all(|key| raw.contains_key(*key))
                    }) else {
                        snapshot.token_issue = Some(GatewayCompatibility::Binding);
                        continue;
                    };
                    let primary_cap = raw
                        .get("capability")
                        .or_else(|| raw.get("role"))
                        .cloned()
                        .unwrap_or_else(|| "".into());
                    let primary_str = primary_cap.as_str().unwrap_or("");
                    let mut extra_capabilities = Vec::new();
                    if let Some(items) = raw.get("capabilities").and_then(Value::as_array) {
                        for item in items {
                            if let Some(name) = item.as_str().filter(|s| !s.is_empty())
                                && name != primary_str
                                && !extra_capabilities.iter().any(|existing| existing == name)
                            {
                                extra_capabilities.push(name.to_owned());
                            }
                        }
                    }
                    snapshot.tokens.push(TokenBinding {
                        token: Secret::new(token.clone()),
                        agent: raw["agent"].clone(),
                        service: raw["service"].clone(),
                        capability: primary_cap,
                        extra_capabilities,
                        vault_token: raw["token"].clone(),
                        account: raw
                            .get("account")
                            .cloned()
                            .unwrap_or_else(|| "agent".into()),
                    });
                    let has = |field| {
                        snapshot
                            .canonical_timestamps
                            .value_at(&["token_map", token, field])
                            .is_some()
                    };
                    snapshot.token_timestamps.push(TokenTimestamps {
                        delegated: raw.contains_key("delegated"),
                        token: snapshot
                            .canonical_timestamps
                            .key_at(&["token_map", token])
                            .is_some(),
                        agent: has("agent"),
                        service: has("service"),
                        capability: has("capability")
                            || (!raw.contains_key("capability") && has("role")),
                        vault_token: has("token"),
                        account: has("account"),
                        view_non_json: ["service", "capability", "account"].iter().any(|field| {
                            snapshot
                                .canonical_timestamps
                                .has_under(&["token_map", token, field])
                        }) || (!raw.contains_key("capability")
                            && snapshot.canonical_timestamps.has_under(&[
                                "token_map",
                                token,
                                "role",
                            ])),
                    });
                }
            } else if python_truthy(raw_tokens) {
                snapshot.token_issue = Some(GatewayCompatibility::TokenMap);
            }
        }
        // The compiler uses the first matching template; the request-time source
        // cache uses the last record for (agent, service, capability). Retain both
        // observable orders while sharing the same typed binding representation.
        let (compiler_contracts, contract_issues) = document_contracts(document, timestamps);
        let compiler_annotations = contract_issues.annotations.clone();
        snapshot.contract_issues = contract_issues;
        snapshot.contract_issues.annotations.clear();
        for (binding, annotation) in compiler_contracts.iter().zip(&compiler_annotations) {
            if !annotation.runtime_available {
                continue;
            }
            if let Some(index) = snapshot.contracts.iter().position(|previous| {
                previous.agent == binding.agent
                    && previous.service == binding.service
                    && previous.capability == binding.capability
            }) {
                snapshot.contracts[index] = binding.clone();
                snapshot.contract_issues.annotations[index] = annotation.clone();
            } else {
                snapshot.contracts.push(binding.clone());
                snapshot
                    .contract_issues
                    .annotations
                    .push(annotation.clone());
            }
        }
        for fields in document
            .get("agents")
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|agents| agents.values())
        {
            for encoded in fields["binding_grants"]
                .as_object()
                .into_iter()
                .flat_map(|grants| grants.values())
            {
                let issued: crate::policy::delegation::IssuedAccess = serde_json::from_str(
                    encoded
                        .as_str()
                        .ok_or("binding grant must be an encoded host record")?,
                )?;
                issued.validate()?;
                snapshot
                    .delegated_contracts
                    .push((issued.contract_binding()?, issued));
            }
        }
        // IAM already contains its authored/compiled permissions. Only the
        // host-format compiler synthesizes new route permissions.
        if host_centric && let Some(registry) = &snapshot.registry {
            for (binding, typed) in snapshot.tokens.iter().zip(&snapshot.token_timestamps) {
                if typed.service || typed.capability {
                    continue;
                }
                if let Some(service) = binding
                    .service
                    .as_str()
                    .and_then(|name| registry.services.get(name))
                {
                    if unhashable(&binding.capability) {
                        return Err("gateway capability cannot be used as a registry key".into());
                    }
                    let routes = compile_routes_with_annotations(
                        service,
                        binding,
                        &compiler_contracts,
                        &compiler_annotations,
                    );
                    if typed.agent && !routes.is_empty() {
                        return Err(
                            "typed gateway agent is not a valid permission condition".into()
                        );
                    }
                    snapshot.routes.extend(routes);
                }
            }
        }
        Ok(snapshot)
    }

    pub fn registry(&self) -> Option<Arc<Registry>> {
        self.registry.clone()
    }

    pub fn docker_service(&self, name: &str) -> Option<&ServiceDefinition> {
        self.registry
            .as_deref()?
            .services
            .get(name)
            .filter(|service| service.docker.is_some())
    }

    pub fn docker_for_endpoint(&self, host: &str, port: u16) -> Option<&ServiceDefinition> {
        self.registry.as_deref()?.services.values().find(|service| {
            service
                .docker
                .as_ref()
                .is_some_and(|endpoint| endpoint.matches(host, port))
        })
    }

    pub fn provider_for_host(&self, host: &str) -> Option<&str> {
        let name = self.hosts.get(&host.to_lowercase())?;
        (self.registry.as_ref()?.services.contains_key(name) && self.agents.contains_key(name))
            .then_some(name.as_str())
    }

    pub fn provider_for_authority(&self, host: &str, port: u16) -> Option<&str> {
        self.provider_for_host(host).or_else(|| {
            self.canonical["origin_map"]
                .as_object()?
                .iter()
                .find_map(|(origin, service)| {
                    let uri: hyper::Uri = origin.parse().ok()?;
                    let name = service.as_str()?;
                    (uri.host()
                        .is_some_and(|candidate| candidate.eq_ignore_ascii_case(host))
                        && uri.port_u16() == Some(port)
                        && self.agents.contains_key(name)
                        && self.registry.as_ref()?.services.contains_key(name))
                    .then_some(name)
                })
        })
    }

    pub fn provider_for_request(&self, request: &GatewayRequest<'_>) -> Option<&str> {
        let hosts = self.hosts_for_request(request);
        let name = hosts.get(&request.host.to_lowercase())?;
        let (name, _) = self.registry.as_ref()?.services.get_key_value(name)?;
        self.agents.contains_key(name).then_some(name.as_str())
    }

    pub fn configured_agent_id(&self, name: &str) -> Option<&str> {
        self.agents.get(name)?.as_deref()
    }

    /// Answer one advertised collaboration label without copying token,
    /// credential, account, host or route inventories out of this owner.
    pub fn room_capability_authorized(
        &self,
        agent: &str,
        id: &str,
        provider: &str,
        capability: &str,
    ) -> bool {
        if self.token_issue.is_some() || self.configured_agent_id(agent) != Some(id) {
            return false;
        }
        // The current per-agent service surface selects the last binding for
        // a service. An earlier capability must not survive its replacement.
        self.tokens
            .iter()
            .zip(&self.token_timestamps)
            .rev()
            .find(|(binding, typed)| {
                !typed.agent
                    && !typed.service
                    && binding.agent == agent
                    && binding.service == provider
                    && self.canonical["token_map"][binding.token.expose_secret()]
                        .get("delegated")
                        .is_none()
            })
            .is_some_and(|(binding, typed)| {
                !typed.capability
                    && binding.authorizes_capability(capability)
                    && !self.canonical["token_map"][binding.token.expose_secret()]["expires_at"]
                        .as_str()
                        .is_some_and(|exp| crate::policy::delegation::expired(Some(exp)))
                    && self.token_work_binding_active(binding.token.expose_secret())
            })
    }

    pub fn compiled_routes(&self) -> &[CompiledRoute] {
        &self.routes
    }

    /// Borrow the compiled configuration. A caller copying this view must wipe
    /// token strings and omit them from diagnostic Debug.
    pub fn canonical_gateway(&self) -> &Value {
        &self.canonical
    }
    pub(crate) fn canonical_timestamps(&self) -> &TimestampPaths {
        &self.canonical_timestamps
    }

    /// Select only a saved token for this exact adopted check dependency.
    /// Normal selection still verifies its current route, host and authority.
    pub fn capability_token(&self, agent: &str, service: &str, capability: &str) -> Option<Secret> {
        self.tokens
            .iter()
            .zip(&self.token_timestamps)
            .find(|(binding, typed)| {
                !typed.token
                    && !typed.agent
                    && !typed.service
                    && !typed.capability
                    && binding.agent == agent
                    && binding.service == service
                    && binding.authorizes_capability(capability)
                    && !self.canonical["token_map"][binding.token.expose_secret()]["expires_at"]
                        .as_str()
                        .is_some_and(|exp| crate::policy::delegation::expired(Some(exp)))
                    && self.token_work_binding_active(binding.token.expose_secret())
            })
            .map(|(binding, _)| binding.token.clone())
    }

    /// Exact per-agent provisioning map (service -> active token). This reads
    /// source agent_env, including supplied IAM data, without minting tokens.
    pub fn agent_environment_json(&self, agent: &str) -> Result<Secret, Error> {
        let empty = Value::Object(Map::new());
        if self
            .canonical_timestamps
            .key_at(&["agent_env", agent])
            .is_some()
        {
            return Ok(Secret::new("{}"));
        }
        if self.canonical_timestamps.has_under(&["agent_env", agent]) {
            return Err("gateway provisioning contains a non-JSON timestamp".into());
        }
        let value = match self.canonical.get("agent_env") {
            None => &empty,
            Some(environment) => environment
                .as_object()
                .ok_or("gateway provisioning environment must be an object")?
                .get(agent)
                .unwrap_or(&empty),
        };
        Ok(Secret::new(crate::python_json::encode(value)))
    }

    /// Authenticated agent API projection of live bindings. The caller has
    /// already established this trusted agent; a request header is not identity.
    pub fn agent_services_json(&self, agent: &str) -> Result<Secret, ServiceViewError> {
        if self.token_issue.is_some() {
            return Err(ServiceViewError::Compatibility);
        }
        if self
            .tokens
            .iter()
            .zip(&self.token_timestamps)
            .any(|(binding, typed)| {
                (!typed.agent && unhashable(&binding.agent))
                    || (!typed.service && unhashable(&binding.service))
            })
        {
            return Err(ServiceViewError::Type);
        }
        let mut reverse_hosts = BTreeMap::new();
        if let Some(hosts) = self.canonical.get("host_map").and_then(Value::as_object) {
            for (host, service) in hosts {
                if self
                    .canonical_timestamps
                    .value_at(&["host_map", host])
                    .is_none()
                    && unhashable(service)
                {
                    return Err(ServiceViewError::Type);
                }
                // Only source string service names match the registry. Last
                // source host wins independently of sorted exact-lookup maps.
                if self
                    .canonical_timestamps
                    .value_at(&["host_map", host])
                    .is_none()
                    && let Some(service) = service.as_str()
                {
                    reverse_hosts.insert(
                        service,
                        (
                            host.as_str(),
                            self.canonical_timestamps
                                .key_at(&["host_map", host])
                                .is_some(),
                        ),
                    );
                }
            }
        }
        // Source builds the complete agent map before JSON serialization.
        // Preserve first insertion order and the last binding's value without
        // allocating token copies for bindings that will be replaced.
        let mut winners = indexmap::IndexMap::new();
        for (binding, typed) in self
            .tokens
            .iter()
            .zip(&self.token_timestamps)
            .filter(|(binding, typed)| !typed.agent && binding.agent == agent)
        {
            if self.canonical["token_map"][binding.token.expose_secret()]["expires_at"]
                .as_str()
                .is_some_and(|exp| crate::policy::delegation::expired(Some(exp)))
                || !self.token_work_binding_active(binding.token.expose_secret())
            {
                continue;
            }
            // A datetime service key cannot be replaced by a same-spelled
            // ordinary string key in Python; it remains non-JSON in the map.
            if typed.service {
                return Err(ServiceViewError::Type);
            }
            let Some(name) = binding.service.as_str() else {
                return Err(ServiceViewError::Compatibility);
            };
            let delegated = self.canonical["token_map"][binding.token.expose_secret()]
                .get("delegated")
                .is_some();
            if delegated
                && winners.get(name).is_some_and(
                    |(previous, _): &(&TokenBinding, &TokenTimestamps)| {
                        self.canonical["token_map"][previous.token.expose_secret()]
                            .get("delegated")
                            .is_none()
                    },
                )
            {
                continue;
            }
            winners.insert(name, (binding, typed));
        }
        let mut services = Value::Object(Map::new());
        for (name, (binding, typed)) in winners {
            if typed.token || typed.view_non_json {
                wipe_json(&mut services);
                return Err(ServiceViewError::Type);
            }
            let mut service = Map::new();
            let (host, typed_host) = reverse_hosts.get(name).copied().unwrap_or(("", false));
            if typed_host {
                wipe_json(&mut services);
                return Err(ServiceViewError::Type);
            }
            let mut all_caps: Vec<&str> = binding.capabilities();
            for (cb, issued) in &self.delegated_contracts {
                if cb.agent == agent
                    && cb.service == name
                    && issued.action["authorize_capability"] == true
                    && !crate::policy::delegation::expired(issued.expires_at.as_deref())
                    && issued
                        .work_binding
                        .as_ref()
                        .is_none_or(|wb| self.work_binding_is_active(wb))
                    && !all_caps.contains(&cb.capability.as_str())
                {
                    all_caps.push(cb.capability.as_str());
                }
            }
            let mut endpoints: BTreeMap<_, _> = BTreeMap::new();
            if let Some(definition) = self
                .registry
                .as_deref()
                .and_then(|registry| registry.services.get(name))
            {
                for cap_name in &all_caps {
                    if let Some(capability) = definition.capabilities.get(*cap_name) {
                        endpoints.extend(definition.endpoints_for(capability));
                    }
                }
            }
            if !endpoints.is_empty() {
                service.insert("endpoints".into(), json!(endpoints));
            }
            let default = endpoints
                .values()
                .find(|endpoint| endpoint.credential == EndpointCredential::Inject)
                .or_else(|| endpoints.values().next())
                .and_then(|endpoint| endpoint.origin.parse::<hyper::Uri>().ok());
            let host = default.as_ref().and_then(hyper::Uri::host).unwrap_or(host);
            service.insert("host".into(), host.into());
            if endpoints.is_empty()
                || endpoints
                    .values()
                    .any(|endpoint| endpoint.credential == EndpointCredential::Inject)
            {
                service.insert("token".into(), binding.token.expose_secret().into());
            }
            service.insert("capability".into(), binding.capability.clone());
            if all_caps.len() > 1 {
                service.insert("capabilities".into(), json!(all_caps));
            }
            service.insert("account".into(), binding.account.clone());
            let authorizations: Vec<_> = self.tokens.iter().filter(|binding| binding.agent == agent && binding.service == name)
                .filter_map(|binding| {
                    let encoded = self.canonical["token_map"][binding.token.expose_secret()]["delegated"].as_str()?;
                    let issued: crate::policy::delegation::IssuedAccess = serde_json::from_str(encoded).ok()?;
                    Some(json!({"approval_id":issued.approval_id,"token":binding.token.expose_secret(),"capability":binding.capability,"host":issued.action["host"],"endpoints":issued.action["endpoints"],
                        "account":binding.account,"resources":issued.action["resources"],"expires_at":issued.expires_at}))
                }).collect();
            if let Some(authorization) = authorizations
                .iter()
                .find(|authorization| authorization["token"] == binding.token.expose_secret())
            {
                service.insert("host".into(), authorization["host"].clone());
            }
            if !authorizations.is_empty() {
                service.insert("authorizations".into(), json!(authorizations));
            }
            services
                .as_object_mut()
                .unwrap()
                .insert(name.into(), Value::Object(service));
        }
        let encoded = crate::python_json::encode(&services);
        wipe_json(&mut services);
        Ok(Secret::new(encoded))
    }

    /// Project the existing caller-visible catalog without copying secret fields
    /// into discovery output. Definition effects stay undisclosed when their
    /// configured contents have no existing disclosure grant.
    pub fn policy_capabilities(&self, agent: &str) -> Result<Value, ServiceViewError> {
        let encoded = self.agent_services_json(agent)?;
        let visible = GatewayJson(
            serde_json::from_str(encoded.expose_secret())
                .map_err(|_| ServiceViewError::Compatibility)?,
        );
        let authorized: Vec<_> = visible.0.as_object().ok_or(ServiceViewError::Compatibility)?.iter().map(|(name, binding)| {
            let revision = self.registry.as_ref().and_then(|registry|registry.services.get(name))
                .map(|definition|crate::approvals::pending::digest(&definition.raw));
            let mut entry = json!({"service":name,"capability":binding["capability"],"definition_revision":revision,
                "supported":revision.is_some(),"granted":null,"configured_authorization":true,"requestable":true,"prohibited":null,"unavailable":null,
                "permission_observation":"recorded_binding","readiness_observation":"unknown","effects_observation":"undisclosed",
                "owner":"GET /gateway/services; current gateway/contract/credential/network checks"});
            if let Some(caps) = binding.get("capabilities") {
                entry["capabilities"] = caps.clone();
            }
            entry
        }).collect();
        Ok(
            json!({"observation":"current","authorized":authorized,"available":self.available_services(agent),
            "limits":"Available catalog descriptions are requestable, not granted. Configured effect-model contents require their existing disclosure authority. No upstream readiness or credential-resolution probe was performed."}),
        )
    }

    /// Call only after `agent_services_json` succeeds for the same agent. This
    /// borrows binding names without parsing or copying the returned secrets.
    pub fn available_services(&self, agent: &str) -> Value {
        let Some(registry) = &self.registry else {
            return Value::Array(Vec::new());
        };
        let authorized = self
            .tokens
            .iter()
            .zip(&self.token_timestamps)
            .filter(|(binding, typed)| !typed.agent && binding.agent == agent)
            .filter_map(|(binding, _)| binding.service.as_str())
            .collect();
        registry.available_services(&authorized)
    }

    // A grant can route only its own token. Selection below still checks its
    // current beneficiary/run and resources before using this request-local map.
    fn hosts_for_request(&self, request: &GatewayRequest<'_>) -> Cow<'_, HostMap> {
        if let Some(service) = request
            .origin
            .and_then(|origin| self.canonical["origin_map"].get(origin))
            .and_then(Value::as_str)
        {
            return Cow::Owned(HostMap::from([(
                request.host.to_lowercase(),
                service.to_owned(),
            )]));
        }
        if let Some(registry) = self.registry.as_deref() {
            for binding in &self.tokens {
                let Some(encoded) =
                    self.canonical["token_map"][binding.token.expose_secret()]["delegated"]
                        .as_str()
                else {
                    continue;
                };
                let Ok(issued) =
                    serde_json::from_str::<crate::policy::delegation::IssuedAccess>(encoded)
                else {
                    continue;
                };
                let (Some(host), Some(service)) = (
                    issued.action["host"].as_str(),
                    issued.action["service"].as_str(),
                ) else {
                    continue;
                };
                let destination_matches =
                    if let Some(endpoints) = issued.action["endpoints"].as_object() {
                        endpoints
                            .values()
                            .any(|endpoint| endpoint["origin"].as_str() == request.origin)
                    } else {
                        host.eq_ignore_ascii_case(request.host)
                    };
                if !destination_matches {
                    continue;
                }
                let hosts = HostMap::from([(request.host.to_lowercase(), service.to_owned())]);
                if extract_token(registry, &hosts, request)
                    .is_some_and(|token| token.expose_secret() == binding.token.expose_secret())
                {
                    return Cow::Owned(hosts);
                }
            }
        }
        Cow::Borrowed(&self.hosts)
    }

    pub fn select(&self, request: GatewayRequest<'_>) -> GatewayDecision {
        let hosts = self.hosts_for_request(&request);
        if let Some(origin) = request.origin
            && let Some(service) = self.canonical["origin_map"].get(origin)
            && !service
                .as_str()
                .and_then(|name| self.registry.as_deref()?.services.get(name))
                .is_some_and(|definition| {
                    definition
                        .endpoints
                        .values()
                        .any(|endpoint| endpoint.origin == origin)
                })
        {
            return denied(503, "SERVICE_ENDPOINT_UNAVAILABLE");
        }
        let extracted_token = self
            .registry
            .as_deref()
            .and_then(|registry| extract_token(registry, &hosts, &request));
        if let Some(token) = extracted_token.as_ref()
            && self.canonical["token_map"][token.expose_secret()]["expires_at"]
                .as_str()
                .is_some_and(|exp| crate::policy::delegation::expired(Some(exp)))
        {
            return denied(403, "SERVICE_AUTHORIZATION_EXPIRED_OR_OUT_OF_SCOPE");
        }
        if let Some(token) = extracted_token.as_ref()
            && let Some(raw_binding) = self.canonical["token_map"][token.expose_secret()]
                .get("work_binding")
                .filter(|value| !value.is_null())
        {
            let active = serde_json::from_value::<crate::coord_rooms::work::WorkBinding>(
                raw_binding.clone(),
            )
            .ok()
            .is_some_and(|binding| {
                matches!(request.route_mode, RouteMode::CompiledPolicy(policy) if binding.is_active(policy))
            });
            if !active {
                return denied(403, "SERVICE_AUTHORIZATION_EXPIRED_OR_OUT_OF_SCOPE");
            }
        }
        let issued = extracted_token
            .and_then(|token| {
                self.canonical["token_map"][token.expose_secret()]["delegated"].as_str()
            })
            .map(|encoded| {
                serde_json::from_str::<crate::policy::delegation::IssuedAccess>(encoded)
            });
        let issued = match issued {
            Some(Ok(issued)) => {
                let path = request.request.target.split('?').next().unwrap_or_default();
                let current = matches!(request.route_mode, RouteMode::CompiledPolicy(policy) if issued.active(policy));
                if !current
                    || issued.action["endpoints"]
                        .as_object()
                        .is_some_and(|endpoints| {
                            !endpoints
                                .values()
                                .any(|endpoint| endpoint["origin"].as_str() == request.origin)
                        })
                    || !issued.action["resources"].as_array().is_some_and(|paths| {
                        paths.iter().any(|pattern| {
                            pattern
                                .as_str()
                                .is_some_and(|pattern| resource_matches(path, pattern))
                        })
                    })
                {
                    return denied(403, "SERVICE_AUTHORIZATION_EXPIRED_OR_OUT_OF_SCOPE");
                }
                Some(issued)
            }
            Some(Err(_)) => return denied(403, "SERVICE_AUTHORIZATION_UNAVAILABLE"),
            None => None,
        };
        if let Some(hosts) = self.canonical.get("host_map") {
            let Some(hosts) = hosts.as_object() else {
                return incompatible(GatewayCompatibility::HostMap);
            };
            if hosts
                .get(&request.host.to_lowercase())
                .is_some_and(|value| python_truthy(value) && unhashable(value))
                && self
                    .canonical_timestamps
                    .value_at(&["host_map", &request.host.to_lowercase()])
                    .is_none()
            {
                return incompatible(GatewayCompatibility::HostMap);
            }
        }
        let mut decision = match self.registry.as_deref() {
            Some(registry) => select_route_inner(
                registry,
                &hosts,
                &self.tokens,
                &self.contracts,
                &self.contract_issues,
                &self.token_timestamps,
                request,
            ),
            // Source cannot extract a configured token without registry metadata.
            // It still contains the reserved token prefix before ordinary traffic.
            None => unresolved_token(request.request.headers),
        };
        // Independent operator bindings keep their existing selection order.
        // A derived binding is another source of access, checked at each use;
        // it never replaces the operator's values or enables another agent's token.
        if (matches!(decision, GatewayDecision::Deny { .. })
            || matches!(&decision, GatewayDecision::Selected { credential } if credential.missing_route_allow))
            && let (Some(registry), RouteMode::CompiledPolicy(policy)) =
                (self.registry.as_deref(), request.route_mode)
        {
            for (binding, authority) in &self.delegated_contracts {
                if !matches!(request.identity, TrustedIdentity::Agent(agent) if agent == binding.agent)
                    || !authority.active(policy)
                {
                    continue;
                }
                let Some(service) = registry.services.get(&binding.service) else {
                    continue;
                };
                let independent = policy.evaluate_gateway_request(crate::policy::GatewayRequest {
                    service: &binding.service,
                    capability: &binding.capability,
                    agent: &binding.agent,
                    method: request.request.method,
                    path: request.request.target.split('?').next().unwrap_or_default(),
                });
                if independent.matched_resource.is_some() && independent.effect != Effect::Allow {
                    continue;
                }
                let authorizes_extra = authority.action["authorize_capability"] == true;
                let mut effective_tokens = Vec::new();
                let mut effective_timestamps = Vec::new();
                for (token, typed) in self.tokens.iter().zip(&self.token_timestamps) {
                    if token.agent != binding.agent || token.service != binding.service {
                        continue;
                    }
                    if token.authorizes_capability(&binding.capability) {
                        effective_tokens.push(token.clone());
                        effective_timestamps.push(*typed);
                    } else if authorizes_extra {
                        let key = token.token.expose_secret();
                        let entry = &self.canonical["token_map"][key];
                        if entry.get("delegated").is_some()
                            || entry["expires_at"]
                                .as_str()
                                .is_some_and(|exp| crate::policy::delegation::expired(Some(exp)))
                            || !self.token_work_binding_active(key)
                        {
                            continue;
                        }
                        let mut cloned = token.clone();
                        cloned.capability = Value::String(binding.capability.clone());
                        cloned.extra_capabilities.clear();
                        effective_tokens.push(cloned);
                        effective_timestamps.push(*typed);
                    }
                }
                let routes: Vec<_> = effective_tokens
                    .iter()
                    .flat_map(|token| compile_routes(service, token, std::slice::from_ref(binding)))
                    .collect();
                // Use the existing generated-route replacement owner. Routes
                // from another binding cannot make this binding's operations
                // available. Authored rules, task rules and denials remain.
                let scoped = policy.with_gateway_routes(&routes);
                let mut candidate = select_route_inner(
                    registry,
                    &hosts,
                    &effective_tokens,
                    std::slice::from_ref(binding),
                    &ContractIssues::default(),
                    &effective_timestamps,
                    GatewayRequest {
                        route_mode: RouteMode::CompiledPolicy(&scoped),
                        ..request
                    },
                );
                if let GatewayDecision::Selected { credential } = &mut candidate
                    && !credential.missing_route_allow
                    && credential.binding_id.as_deref() == Some(binding.binding_id.as_str())
                    && credential
                        .contract_operation
                        .as_ref()
                        .is_some_and(|operation| binding.grantable_operations.contains(operation))
                {
                    if let Some(cred_binding) = authority.action["credential_binding"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                    {
                        credential.authorization_binding = Some(cred_binding.to_owned());
                    }
                    decision = candidate;
                    break;
                }
            }
        }
        if let (GatewayDecision::Selected { credential }, Some(issued)) =
            (&mut decision, issued.as_ref())
        {
            credential.authorization_binding = issued.action["credential_binding"]
                .as_str()
                .map(str::to_owned);
        }
        if let GatewayDecision::Selected { credential } = &decision
            && issued.is_none()
            && self.canonical["token_map"]
                .as_object()
                .is_some_and(|tokens| {
                    let mut saw_matching = false;
                    let mut any_active = false;
                    for entry in tokens.values() {
                        if entry["agent"] == credential.agent
                            && entry["service"] == credential.service
                            && token_entry_authorizes_capability(entry, &credential.capability)
                            && entry.get("delegated").is_none()
                        {
                            saw_matching = true;
                            let time_ok = !entry
                                .get("expires_at")
                                .and_then(Value::as_str)
                                .is_some_and(|exp| crate::policy::delegation::expired(Some(exp)));
                            let work_ok = entry
                                .get("work_binding")
                                .filter(|value| !value.is_null())
                                .is_none_or(|raw| {
                                    serde_json::from_value::<crate::coord_rooms::work::WorkBinding>(
                                        raw.clone(),
                                    )
                                    .ok()
                                    .is_some_and(|binding| {
                                        matches!(request.route_mode, RouteMode::CompiledPolicy(policy) if binding.is_active(policy))
                                    })
                                });
                            if time_ok && work_ok {
                                any_active = true;
                                break;
                            }
                        }
                    }
                    saw_matching && !any_active
                })
        {
            return denied(403, "SERVICE_AUTHORIZATION_EXPIRED_OR_OUT_OF_SCOPE");
        }
        if matches!(decision, GatewayDecision::Selected { .. })
            && let Some(issue) = self.token_issue
        {
            return incompatible(issue);
        }
        decision
    }

    /// A selected capability contract can inspect the complete body. This is
    /// only a buffering decision; `select` still performs all authorization.
    pub fn requires_request_body(&self, request: &GatewayRequest<'_>) -> bool {
        let Some(registry) = self.registry.as_deref() else {
            return false;
        };
        let hosts = self.hosts_for_request(request);
        let Some(token) = extract_token(registry, &hosts, request) else {
            return false;
        };
        if self
            .tokens
            .iter()
            .find(|binding| binding.token.expose_secret() == token.expose_secret())
            .and_then(|binding| registry.services.get(binding.service.as_str()?))
            .is_some_and(|service| service.docker.is_some())
            && request.request.method == "POST"
            && request.request.target.split('?').next() != Some("/v1.45/build")
        {
            return true;
        }
        let Some((_, binding)) = self.tokens.iter().enumerate().find(|(index, binding)| {
            !self
                .token_timestamps
                .get(*index)
                .is_some_and(|typed| typed.token)
                && binding.token.expose_secret() == token.expose_secret()
        }) else {
            return false;
        };
        let Some(service_name) = binding.service.as_str() else {
            return false;
        };
        let Some(service) = registry.services.get(service_name) else {
            return false;
        };
        let mut cap_names: Vec<&str> = binding.capabilities();
        let standing_token = self.canonical["token_map"][binding.token.expose_secret()]
            .get("delegated")
            .is_none();
        if standing_token {
            for (cb, issued) in &self.delegated_contracts {
                if binding.agent == cb.agent
                    && cb.service == service_name
                    && issued.action["authorize_capability"] == true
                    && !cap_names.contains(&cb.capability.as_str())
                {
                    cap_names.push(cb.capability.as_str());
                }
            }
        }
        let normalized =
            normalize_path(request.request.target.split('?').next().unwrap_or_default());
        cap_names.into_iter().any(|cap_name| {
            service
                .capabilities
                .get(cap_name)
                .and_then(|cap| cap.contract.as_ref())
                .and_then(|contract| contract.match_operation(request.request.method, &normalized))
                .is_some_and(|operation| {
                    (["POST", "PUT", "PATCH"].contains(&request.request.method)
                        && !operation
                            .request
                            .transport
                            .as_ref()
                            .is_some_and(|transport| {
                                transport.body_format == crate::contracts::BodyFormat::Opaque
                            }))
                        || operation
                            .request
                            .transport
                            .as_ref()
                            .is_some_and(|transport| transport.require_no_body)
                })
        })
    }
}

#[derive(Default)]
struct ContractIssues {
    unavailable: BTreeSet<(String, String, String)>,
    annotations: Vec<ContractAnnotation>,
}
#[derive(Clone)]
struct ContractAnnotation {
    runtime_available: bool,
    template_matches: bool,
    values: TimestampPaths,
}
fn document_contracts(
    document: &Map<String, Value>,
    timestamps: &TimestampPaths,
) -> (Vec<ContractBinding>, ContractIssues) {
    let mut result = Vec::new();
    let mut issues = ContractIssues::default();
    let Some(agents) = document.get("agents").and_then(Value::as_object) else {
        return (result, issues);
    };
    // The runtime callback retains its valid prefix, whereas the compiler
    // continues scanning the full list. Track both in this one pass.
    let mut runtime_loading = true;
    for (agent, config) in agents {
        let Some(config) = config.as_object() else {
            continue;
        };
        let Some(raw_bindings) = config.get("contract_bindings") else {
            continue;
        };
        let Some(bindings) = raw_bindings.as_array() else {
            // Empty strings/dicts iterate zero times in Python. Other non-list
            // values fail either iteration or their first record access.
            if !matches!(raw_bindings, Value::String(value) if value.is_empty())
                && !matches!(raw_bindings, Value::Object(value) if value.is_empty())
            {
                runtime_loading = false;
            }
            continue;
        };
        for (index, raw) in bindings.iter().enumerate() {
            let index = index.to_string();
            let Some(raw) = raw.as_object() else {
                runtime_loading = false;
                continue;
            };
            if ["service", "capability"].iter().any(|field| {
                raw.get(*field).is_none_or(|value| {
                    unhashable(value)
                        && timestamps
                            .value_at(&["agents", agent, "contract_bindings", &index, field])
                            .is_none()
                })
            }) {
                runtime_loading = false;
            }
            if timestamps.key_at(&["agents", agent]).is_some() {
                // Preserve callback failure above, but a temporal agent key is
                // never an ordinary trusted string or a compiled string scope.
                continue;
            }
            let (Some(service), Some(capability)) = (
                raw.get("service").and_then(Value::as_str),
                raw.get("capability").and_then(Value::as_str),
            ) else {
                continue;
            };
            if ["service", "capability"].iter().any(|field| {
                timestamps
                    .value_at(&["agents", agent, "contract_bindings", &index, field])
                    .is_some()
            }) {
                continue;
            }
            let empty = Value::Object(Map::new());
            let values = raw
                .get("bound_values")
                .unwrap_or(&empty)
                .as_object()
                .filter(|_| {
                    timestamps
                        .value_at(&["agents", agent, "contract_bindings", &index, "bound_values"])
                        .is_none()
                });
            let operations = match raw.get("grantable_operations") {
                None => Some(Vec::new()),
                Some(Value::Array(operations)) => operations
                    .iter()
                    .map(|name| name.as_str().map(str::to_owned))
                    .collect(),
                _ => None,
            };
            let operations = operations.filter(|_| {
                !timestamps.has_under(&[
                    "agents",
                    agent,
                    "contract_bindings",
                    &index,
                    "grantable_operations",
                ])
            });
            let template = raw.get("template").map_or(Some(""), Value::as_str);
            let template_matches = template.is_some()
                && timestamps
                    .value_at(&["agents", agent, "contract_bindings", &index, "template"])
                    .is_none();
            let invalid = values.is_none() || operations.is_none();
            if runtime_loading && values.is_none() {
                issues
                    .unavailable
                    .insert((agent.clone(), service.into(), capability.into()));
            } else if runtime_loading {
                // The runtime source cache uses the last record for this key.
                issues
                    .unavailable
                    .remove(&(agent.clone(), service.into(), capability.into()));
            }
            // A matching malformed approval grants no compiled operations, as in
            // _compile_capability_routes. Preserve its position so it cannot fall
            // through to a later record or the no-binding discovery subset.
            result.push(ContractBinding {
                binding_id: raw
                    .get("binding_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .into(),
                agent: agent.clone(),
                service: service.into(),
                capability: capability.into(),
                template: template.unwrap_or("").into(),
                bound_values: values.cloned().unwrap_or_default(),
                grantable_operations: if invalid {
                    Vec::new()
                } else {
                    operations.unwrap()
                },
            });
            issues.annotations.push(ContractAnnotation {
                runtime_available: runtime_loading,
                template_matches,
                values: timestamps.projected(&[
                    "agents",
                    agent,
                    "contract_bindings",
                    &index,
                    "bound_values",
                ]),
            });
        }
    }
    (result, issues)
}

fn mint_gateway_token() -> Result<Secret, Error> {
    let mut bytes = Zeroizing::new([0_u8; 32]);
    SystemRandom::new()
        .fill(bytes.as_mut())
        .map_err(|_| "gateway entropy unavailable")?;
    let mut value = String::with_capacity(68);
    value.push_str("sgw_");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in bytes.iter() {
        value.push(HEX[(byte >> 4) as usize] as char);
        value.push(HEX[(byte & 15) as usize] as char);
    }
    Ok(Secret::new(value))
}

fn compile_gateway_document(
    document: &Map<String, Value>,
    timestamps: &TimestampPaths,
) -> Result<(Value, TimestampPaths), Error> {
    let mut typed = TimestampPaths::default();
    let mut hosts = Map::new();
    if let Some(raw_hosts) = document.get("hosts").and_then(Value::as_object) {
        for (host, raw) in raw_hosts {
            if host != "*"
                && crate::policy::split_destination(host)?.1.is_none()
                && let Some(service) = raw.get("service")
            {
                hosts.insert(host.clone(), service.clone());
                typed.extend(
                    timestamps.copy_under(&["hosts", host, "service"], &["host_map", host]),
                );
                if let Some(value) = timestamps.key_at(&["hosts", host]) {
                    typed.insert_key(&["host_map", host], value.clone());
                }
            }
        }
    }
    let mut origins = Map::new();
    if let Some(configured) = document.get("service_endpoints") {
        for (origin, service) in configured
            .as_object()
            .ok_or("service_endpoints must be a table")?
        {
            let origin = canonical_origin(origin)?;
            if service.as_str().is_none_or(str::is_empty)
                || origins.insert(origin, service.clone()).is_some()
            {
                return Err(
                    "service endpoints require unique origins and nonempty service names".into(),
                );
            }
        }
    }
    let mut gateway = Map::new();
    if !origins.is_empty() {
        gateway.insert("origin_map".into(), Value::Object(origins));
    }
    if document.contains_key("agents") || document.contains_key("services") || !hosts.is_empty() {
        let mut tokens = GatewayJson(Value::Object(Map::new()));
        let mut environment = GatewayJson(Value::Object(Map::new()));
        if let Some(agents) = document.get("agents").and_then(Value::as_object) {
            for (agent, config) in agents {
                let Some(config) = config.as_object() else {
                    continue;
                };
                let empty = Map::new();
                let services = match config.get("services") {
                    None => &empty,
                    Some(Value::Object(services)) => services,
                    _ => continue,
                };
                let mut agent_env = GatewayJson(Value::Object(Map::new()));
                if let Some(value) = timestamps.key_at(&["agents", agent]) {
                    typed.insert_key(&["agent_env", agent], value.clone());
                }
                for (service, config) in services {
                    let source_path = ["agents", agent, "services", service];
                    if timestamps.value_at(&source_path).is_some() {
                        continue;
                    }
                    let (capability, extra_capabilities, vault_token, account) = match config {
                        Value::String(capability) => (
                            Value::String(capability.clone()),
                            Vec::new(),
                            Value::String(String::new()),
                            Value::String("agent".into()),
                        ),
                        Value::Object(config) => {
                            let mut cap_list = Vec::new();
                            if let Some(raw_caps) = config.get("capabilities") {
                                if timestamps.has_under(&[
                                    "agents",
                                    agent,
                                    "services",
                                    service,
                                    "capabilities",
                                ]) {
                                    return Err(
                                        "service capabilities must be strings, not timestamps"
                                            .into(),
                                    );
                                }
                                let Some(items) = raw_caps.as_array() else {
                                    return Err(
                                        "service capabilities must be a non-empty list of strings"
                                            .into(),
                                    );
                                };
                                if items.is_empty() {
                                    return Err(
                                        "service capabilities must be a non-empty list of strings"
                                            .into(),
                                    );
                                }
                                for item in items {
                                    let Some(name) = item.as_str().filter(|s| !s.is_empty()) else {
                                        return Err(
                                            "service capabilities entries must be non-empty strings"
                                                .into(),
                                        );
                                    };
                                    if !cap_list.iter().any(|existing| existing == name) {
                                        cap_list.push(name.to_owned());
                                    }
                                }
                            }
                            let primary = config
                                .get("capability")
                                .or_else(|| config.get("role"))
                                .cloned()
                                .unwrap_or_else(|| {
                                    cap_list
                                        .first()
                                        .cloned()
                                        .map(Value::String)
                                        .unwrap_or_else(|| "".into())
                                });
                            (
                                primary,
                                cap_list,
                                config.get("token").cloned().unwrap_or_else(|| "".into()),
                                config
                                    .get("account")
                                    .cloned()
                                    .unwrap_or_else(|| "agent".into()),
                            )
                        }
                        _ => continue,
                    };
                    if !python_truthy(&capability) {
                        continue;
                    }
                    let token = mint_gateway_token()?;
                    let key = token.expose_secret();
                    typed.extend(
                        timestamps
                            .copy_key_as_value(&["agents", agent], &["token_map", key, "agent"]),
                    );
                    typed.extend(
                        timestamps.copy_key_as_value(&source_path, &["token_map", key, "service"]),
                    );
                    if let Some(value) = timestamps.key_at(&source_path) {
                        typed.insert_key(&["agent_env", agent, service], value.clone());
                    }
                    if let Some(config) = config.as_object() {
                        for field in ["capability", "token", "account"] {
                            let source_field =
                                if field == "capability" && !config.contains_key(field) {
                                    "role"
                                } else {
                                    field
                                };
                            typed.extend(timestamps.copy_under(
                                &["agents", agent, "services", service, source_field],
                                &["token_map", key, field],
                            ));
                        }
                    }
                    let mut binding = Map::new();
                    binding.insert("agent".into(), agent.clone().into());
                    binding.insert("service".into(), service.clone().into());
                    let primary_str = capability.as_str().map(str::to_owned);
                    binding.insert("capability".into(), capability);
                    if !extra_capabilities.is_empty() {
                        let mut merged = Vec::new();
                        if let Some(p) = primary_str.filter(|s| !s.is_empty()) {
                            merged.push(p);
                        }
                        for c in extra_capabilities {
                            if !merged.contains(&c) {
                                merged.push(c);
                            }
                        }
                        if merged.len() > 1 {
                            binding.insert("capabilities".into(), json!(merged));
                        }
                    }
                    binding.insert("token".into(), vault_token);
                    binding.insert("account".into(), account);
                    if let Some(raw_exp) = config
                        .as_object()
                        .and_then(|fields| fields.get("expires_at"))
                        .filter(|value| !value.is_null())
                    {
                        match raw_exp.as_str() {
                            Some("") => {}
                            Some(expires_at) => {
                                binding.insert("expires_at".into(), expires_at.into());
                            }
                            None => {
                                binding.insert("expires_at".into(), "invalid".into());
                            }
                        }
                    }
                    if let Some(raw_binding) = config
                        .as_object()
                        .and_then(|fields| fields.get("work_binding"))
                        .filter(|value| !value.is_null())
                    {
                        binding.insert("work_binding".into(), raw_binding.clone());
                    }
                    tokens
                        .0
                        .as_object_mut()
                        .unwrap()
                        .insert(token.expose_secret().into(), Value::Object(binding));
                    agent_env
                        .0
                        .as_object_mut()
                        .unwrap()
                        .insert(service.clone(), token.expose_secret().into());
                }
                for encoded in config
                    .get("service_grants")
                    .and_then(Value::as_object)
                    .into_iter()
                    .flat_map(|grants| grants.values())
                {
                    let encoded = encoded
                        .as_str()
                        .ok_or("service permission must be an encoded host record")?;
                    let issued: crate::policy::delegation::IssuedAccess =
                        serde_json::from_str(encoded)?;
                    issued.validate()?;
                    let action = &issued.action;
                    let service = action["service"].as_str().ok_or("service unavailable")?;
                    let token = mint_gateway_token()?;
                    tokens.0.as_object_mut().expect("tokens").insert(token.expose_secret().into(), json!({
                        "agent":agent,"service":service,"capability":action["capability"],"account":action["account"],
                        "token":action["credential"],"delegated":encoded
                    }));
                }
                environment
                    .0
                    .as_object_mut()
                    .unwrap()
                    .insert(agent.clone(), std::mem::take(&mut agent_env.0));
            }
        }
        gateway.insert("token_map".into(), std::mem::take(&mut tokens.0));
        gateway.insert("agent_env".into(), std::mem::take(&mut environment.0));
        gateway.insert("host_map".into(), Value::Object(hosts));
    }
    if let Some(ttl) = document
        .get("gateway")
        .and_then(|gateway| gateway.get("grant_ttl_seconds"))
    {
        gateway.insert("grant_ttl_seconds".into(), ttl.clone());
        typed.extend(
            timestamps.copy_under(&["gateway", "grant_ttl_seconds"], &["grant_ttl_seconds"]),
        );
    }
    Ok((Value::Object(gateway), typed))
}
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CompiledRoute {
    pub agent: String,
    pub service: String,
    pub capability: String,
    pub methods: Vec<String>,
    pub path: String,
}

pub fn compile_routes(
    service: &ServiceDefinition,
    binding: &TokenBinding,
    contracts: &[ContractBinding],
) -> Vec<CompiledRoute> {
    compile_routes_with_annotations(service, binding, contracts, &[])
}

fn compile_routes_with_annotations(
    service: &ServiceDefinition,
    binding: &TokenBinding,
    contracts: &[ContractBinding],
    annotations: &[ContractAnnotation],
) -> Vec<CompiledRoute> {
    if service.name != binding.service {
        return Vec::new();
    }
    let Some(agent) = binding.agent.as_str() else {
        return Vec::new();
    };
    let mut compiled = Vec::new();
    for cap_name in binding.capabilities() {
        let Some(capability) = service.capabilities.get(cap_name) else {
            continue;
        };
        let make = |methods, path| CompiledRoute {
            agent: agent.into(),
            service: service.name.clone(),
            capability: capability.name.clone(),
            methods,
            path,
        };
        let Some(contract) = &capability.contract else {
            compiled.extend(
                capability
                    .routes
                    .iter()
                    .map(|route| make(route.methods.clone(), route.path.clone())),
            );
            continue;
        };
        let state = contracts.iter().enumerate().find(|(index, state)| {
            annotations
                .get(*index)
                .is_none_or(|annotation| annotation.template_matches)
                && state.agent == binding.agent
                && state.service == service.name
                && state.capability == capability.name
                && state.template == contract.template
        });
        let empty = Map::new();
        let empty_types = TimestampPaths::default();
        let value_types = state
            .and_then(|(index, _)| annotations.get(index))
            .map_or(&empty_types, |annotation| &annotation.values);
        let state = state.map(|(_, state)| state);
        let values = state.map_or(&empty, |state| &state.bound_values);
        let mut seen = BTreeSet::new();
        let operations: Vec<_> = if let Some(state) = state {
            state
                .grantable_operations
                .iter()
                .filter(|name| seen.insert(*name))
                .filter_map(|name| {
                    contract
                        .grantable_operations()
                        .rev()
                        .find(|operation| &operation.name == name)
                })
                .collect()
        } else {
            contract
                .grantable_operations()
                .filter(|operation| operation.is_prebinding_grantable())
                .collect()
        };
        compiled.extend(operations.into_iter().filter_map(|operation| {
            if operation.bound_value_references().iter().any(|name| {
                !contract.bindings.contains_key(*name)
                    || values.get(*name).is_none_or(Value::is_null)
                    || value_types.key_at(&[name]).is_some()
            }) {
                return None;
            }
            if operation.request.path_params.values().any(|constraint| {
                !constraint.equals_var.is_empty()
                    && value_types.value_at(&[&constraint.equals_var]).is_some()
            }) {
                return None;
            }
            operation
                .resolved_path(values)
                .map(|path| make(vec![operation.request.method.to_uppercase()], path))
        }));
    }
    compiled
}

pub fn method_matches(method: &str, methods: &[String]) -> bool {
    methods
        .iter()
        .any(|allowed| allowed == "*" || allowed.eq_ignore_ascii_case(method))
}

pub(crate) use safeyolo_policy::gateway_resource_matches;
pub use safeyolo_policy::{normalize_path, resource_matches};

#[derive(Clone, Copy)]
pub enum TrustedIdentity<'a> {
    Agent(&'a str),
    Missing,
    Conflict,
}
#[derive(Clone, Copy)]
pub enum RouteMode<'a> {
    CompiledPolicy(&'a Policy),
    LocalFallback,
}
#[derive(Clone, Copy)]
pub struct GatewayRequest<'a> {
    pub identity: TrustedIdentity<'a>,
    pub host: &'a str,
    pub origin: Option<&'a str>,
    pub request: ContractRequest<'a>,
    /// Explicitly select production compiled permissions or the existing local fallback.
    pub route_mode: RouteMode<'a>,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CredentialSelection {
    /// Selection passed the other binding/contract checks, but admission still
    /// needs a host-recorded exact-route exception before upstream access.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub missing_route_allow: bool,
    /// Current credential definition approved for a run-bound service grant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_binding: Option<String>,
    pub binding_id: Option<String>,
    pub agent: String,
    pub service: String,
    pub capability: String,
    pub vault_token: String,
    pub account: String,
    /// Exact source kind; None means no auth section. Unknown kinds remain
    /// remove-only during injection.
    pub auth_kind: Option<String>,
    pub auth_header: String,
    pub auth_scheme: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub basic_username: Option<String>,
    pub allow_http: bool,
    pub refresh_on_401: bool,
    /// The caller must evaluate/consume applicable risky-route grants before use.
    pub risky_route: Option<RiskyRoute>,
    pub contract_operation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub github_git: Option<crate::github_git::GitHubRequest>,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum GatewayDecision {
    PassThrough,
    Deny {
        status: u16,
        code: String,
        field: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
        strip_headers: Vec<String>,
    },
    Selected {
        credential: Box<CredentialSelection>,
    },
    /// A source-accepted shape reaches an operation the typed native downstream
    /// cannot yet represent. This must never be treated as allow or local fallback.
    Compatibility {
        field: GatewayCompatibility,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayCompatibility {
    TokenMap,
    Binding,
    HostMap,
    ServiceLookup,
    CapabilityLookup,
    VaultReference,
    Account,
    ContractBinding,
}
fn incompatible(field: GatewayCompatibility) -> GatewayDecision {
    GatewayDecision::Compatibility { field }
}
fn unhashable(value: &Value) -> bool {
    matches!(value, Value::Array(_) | Value::Object(_))
}
fn python_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64() != Some(0.),
        Value::String(value) => !value.is_empty(),
        Value::Array(value) => !value.is_empty(),
        Value::Object(value) => !value.is_empty(),
    }
}
fn denied(status: u16, code: &str) -> GatewayDecision {
    GatewayDecision::Deny {
        status,
        code: code.into(),
        field: None,
        detail: None,
        strip_headers: Vec::new(),
    }
}

fn folded_header(headers: &[(String, String)], name: &str) -> String {
    headers
        .iter()
        .filter(|(header, _)| header.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}
// Raw NEL/NBSP bytes and valid UTF-8 whitespace must give the same decision.
const GATEWAY_TOKEN_SEPARATORS: &[u8] = b", \t\n\x0b\x0c\r\x1c\x1d\x1e\x1f\x85\xa0";

pub fn has_gateway_token(raw_value: &[u8]) -> bool {
    // Selection requires exactly one Basic value. Detection also recognizes a
    // synthetic token in a malformed combined header, so it cannot fall through.
    if raw_value.split(|byte| *byte == b',').any(|part| {
        let mut words = part
            .split(u8::is_ascii_whitespace)
            .filter(|word| !word.is_empty());
        if !words
            .next()
            .is_some_and(|word| word.eq_ignore_ascii_case(b"Basic"))
        {
            return false;
        }
        words
            .next()
            .and_then(crate::credential_guard::decode_basic_credentials)
            .is_some_and(|decoded| {
                decoded
                    .split(|byte| *byte == b':')
                    .any(|part| part.starts_with(b"sgw_"))
            })
    }) {
        return true;
    }
    raw_value.windows(4).enumerate().any(|(start, candidate)| {
        candidate == b"sgw_"
            && (start == 0
                || GATEWAY_TOKEN_SEPARATORS.contains(&raw_value[start - 1])
                || (2..=4).any(|width| {
                    start >= width
                        && std::str::from_utf8(&raw_value[start - width..start])
                            .ok()
                            .is_some_and(|text| {
                                text.chars().next().is_some_and(|character| {
                                    character.len_utf8() == width && character.is_whitespace()
                                })
                            })
                }))
    })
}

fn basic_gateway_token(value: &[u8]) -> Option<Secret> {
    let decoded = decoded_basic(value)?;
    let decoded = std::str::from_utf8(&decoded).ok()?;
    let (username, password) = decoded.split_once(':')?;
    if username.is_empty() || !password.starts_with("sgw_") {
        return None;
    }
    Some(Secret::new(password))
}

fn decoded_basic(value: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut words = std::str::from_utf8(value).ok()?.split_ascii_whitespace();
    let scheme = words.next()?;
    if !scheme.eq_ignore_ascii_case("Basic") {
        return None;
    }
    let value = words.next()?;
    if words.next().is_some() {
        return None;
    }
    crate::credential_guard::decode_basic_credentials(value.as_bytes())
}

fn unresolved_token(headers: &[(String, String)]) -> GatewayDecision {
    let strip_headers: Vec<_> = headers
        .iter()
        .filter(|(_, value)| has_gateway_token(&crate::credential_text::source_bytes(value)))
        .map(|(name, _)| name.clone())
        .collect();
    if !strip_headers.is_empty() {
        return GatewayDecision::Deny {
            status: 503,
            code: "GATEWAY_CONFIGURATION_ERROR".into(),
            field: None,
            detail: None,
            strip_headers,
        };
    }
    GatewayDecision::PassThrough
}

pub fn select_route(
    registry: &Registry,
    hosts: &HostMap,
    tokens: &[TokenBinding],
    bindings: &[ContractBinding],
    request: GatewayRequest<'_>,
) -> GatewayDecision {
    select_route_inner(
        registry,
        hosts,
        tokens,
        bindings,
        &ContractIssues::default(),
        &[],
        request,
    )
}
fn select_route_inner(
    registry: &Registry,
    hosts: &HostMap,
    tokens: &[TokenBinding],
    bindings: &[ContractBinding],
    issues: &ContractIssues,
    timestamps: &[TokenTimestamps],
    request: GatewayRequest<'_>,
) -> GatewayDecision {
    let token = extract_token(registry, hosts, &request);
    let service = hosts
        .get(&request.host.to_lowercase())
        .and_then(|name| registry.services.get(name));
    if token.is_none()
        && let Some(service) = service
        && service.endpoints.values().any(|endpoint| {
            Some(endpoint.origin.as_str()) == request.origin
                && endpoint.credential == EndpointCredential::None
        })
    {
        if request
            .request
            .headers
            .iter()
            .any(|(_, value)| has_gateway_token(&crate::credential_text::source_bytes(value)))
        {
            return denied(403, "TOKEN_NOT_ALLOWED_FOR_ENDPOINT");
        }
        let TrustedIdentity::Agent(agent) = request.identity else {
            return denied(403, "AGENT_IDENTITY_REQUIRED");
        };
        let Some((index, binding)) = tokens.iter().enumerate().find(|(index, binding)| {
            !timestamps.get(*index).is_some_and(|typed| typed.delegated)
                && binding.agent == agent
                && binding.service == service.name
        }) else {
            return denied(403, "SERVICE_NOT_AUTHORIZED");
        };
        return select_binding(
            registry,
            hosts,
            binding,
            bindings,
            issues,
            timestamps.get(index).copied().unwrap_or_default(),
            request,
        );
    }
    let Some(token) = token else {
        return unresolved_token(request.request.headers);
    };
    let Some((index, binding)) = tokens.iter().enumerate().find(|(index, binding)| {
        !timestamps.get(*index).is_some_and(|typed| typed.token)
            && binding.token.expose_secret() == token.expose_secret()
    }) else {
        return denied(403, "INVALID_TOKEN");
    };
    select_binding(
        registry,
        hosts,
        binding,
        bindings,
        issues,
        timestamps.get(index).copied().unwrap_or_default(),
        request,
    )
}
fn extract_token(
    registry: &Registry,
    hosts: &HostMap,
    request: &GatewayRequest<'_>,
) -> Option<Secret> {
    // Recognize Basic-wrapped synthetic passwords even at the wrong host.
    // Binding selection then denies host/agent mismatches before resolution.
    if let Some(token) =
        basic_gateway_token(folded_header(request.request.headers, "Authorization").as_bytes())
    {
        return Some(token);
    }
    let header_service = hosts
        .get(&request.host.to_lowercase())
        .and_then(|name| registry.services.get(name));
    let (header, bearer) = header_service
        .and_then(|service| service.auth.as_ref())
        .map_or(("Authorization", true), |auth| {
            (auth.header.as_str(), auth.kind == "bearer")
        });
    header_service.and_then(|_| {
        let value = Zeroizing::new(folded_header(request.request.headers, header));
        if header_service
            .and_then(|service| service.auth.as_ref())
            .is_some_and(|auth| auth.kind == "basic")
        {
            return basic_gateway_token(value.as_bytes());
        }
        let value = if bearer {
            value
                .split_once(' ')
                .map_or(value.as_str(), |(_, value)| value)
        } else {
            &value
        };
        let value = value.trim_matches(crate::policy::python_whitespace);
        value.starts_with("sgw_").then(|| Secret::new(value))
    })
}
fn select_binding(
    registry: &Registry,
    hosts: &HostMap,
    binding: &TokenBinding,
    bindings: &[ContractBinding],
    issues: &ContractIssues,
    typed: TokenTimestamps,
    request: GatewayRequest<'_>,
) -> GatewayDecision {
    let agent = match request.identity {
        TrustedIdentity::Conflict => return denied(403, "AGENT_IDENTITY_CONFLICT"),
        TrustedIdentity::Missing => return denied(403, "AGENT_IDENTITY_REQUIRED"),
        TrustedIdentity::Agent(agent) => agent,
    };
    if typed.agent || binding.agent != agent {
        return denied(403, "AGENT_MISMATCH");
    }
    if typed.service {
        return denied(403, "SERVICE_NOT_FOUND");
    }
    if unhashable(&binding.service) {
        return incompatible(GatewayCompatibility::ServiceLookup);
    }
    let Some(service) = binding
        .service
        .as_str()
        .and_then(|name| registry.services.get(name))
    else {
        return denied(403, "SERVICE_NOT_FOUND");
    };
    if typed.capability {
        return denied(403, "CAPABILITY_NOT_FOUND");
    }
    if unhashable(&binding.capability) {
        return incompatible(GatewayCompatibility::CapabilityLookup);
    }
    let Some(primary_capability) = binding
        .capability
        .as_str()
        .and_then(|name| service.capabilities.get(name))
    else {
        return denied(403, "CAPABILITY_NOT_FOUND");
    };
    let mut capabilities = vec![primary_capability];
    for extra in &binding.extra_capabilities {
        let Some(cap) = service.capabilities.get(extra.as_str()) else {
            return denied(403, "CAPABILITY_NOT_FOUND");
        };
        if !capabilities
            .iter()
            .any(|existing| existing.name == cap.name)
        {
            capabilities.push(cap);
        }
    }
    if hosts.get(&request.host.to_lowercase()).map(String::as_str) != binding.service.as_str() {
        return denied(403, "HOST_MISMATCH");
    }
    let endpoint = service
        .endpoints
        .iter()
        .find(|(_, endpoint)| Some(endpoint.origin.as_str()) == request.origin);
    if endpoint.is_none() && !service.endpoints.is_empty() {
        return denied(403, "SERVICE_ENDPOINT_MISMATCH");
    }
    let auth = service.auth.as_ref().filter(|_| {
        endpoint.is_none_or(|(_, endpoint)| endpoint.credential == EndpointCredential::Inject)
    });
    let auth_header = service
        .auth
        .as_ref()
        .map_or("Authorization", |auth| auth.header.as_str());
    let basic = basic_gateway_token(folded_header(request.request.headers, auth_header).as_bytes())
        .is_some();
    if auth.is_some() && basic != auth.is_some_and(|auth| auth.kind == "basic") {
        return denied(403, "INVALID_TOKEN");
    }
    let path = request.request.target.split('?').next().unwrap_or_default();
    // Route matching normalizes the path. Do not use that result to inject a
    // credential when the raw path can name a different upstream resource.
    let normalized = normalize_path(path);
    let canonical_path = normalized == path;
    // A literal exception may approve a trailing slash as part of its scope.
    // An ordinary normalized route must still never authorize that other path.
    let literal_trailing_slash = path.strip_suffix('/') == Some(normalized.as_str());
    if crate::contracts::reject_path_tricks(path) || (!canonical_path && !literal_trailing_slash) {
        return denied(403, "TRANSPORT_PATH_TRICK");
    }
    let git = if service.github_git {
        if !request.host.eq_ignore_ascii_case("github.com") {
            return denied(403, "HOST_MISMATCH");
        }
        let Some(git) =
            crate::github_git::GitHubRequest::parse(request.request.method, request.request.target)
        else {
            return denied(403, "GITHUB_GIT_REQUEST_INVALID");
        };
        Some(git)
    } else {
        None
    };
    let method = git.as_ref().map_or(request.request.method, |_| "POST");
    let path = git.as_ref().map_or(path, |git| git.path.as_str());

    let mut fallback_selected: Option<GatewayDecision> = None;
    let mut compatibility_denial: Option<GatewayDecision> = None;
    let mut first_denial: Option<GatewayDecision> = None;
    let mut contract_denial: Option<GatewayDecision> = None;
    for capability in &capabilities {
        match select_capability_for_binding(
            service,
            capability,
            agent,
            binding,
            bindings,
            issues,
            typed,
            endpoint,
            auth,
            canonical_path,
            method,
            path,
            git.clone(),
            request,
        ) {
            GatewayDecision::Selected { credential } if !credential.missing_route_allow => {
                return GatewayDecision::Selected { credential };
            }
            selected @ GatewayDecision::Selected { .. } => {
                if fallback_selected.is_none() {
                    fallback_selected = Some(selected);
                }
            }
            decision @ GatewayDecision::Compatibility { .. } => {
                if compatibility_denial.is_none() {
                    compatibility_denial = Some(decision);
                }
            }
            decision @ GatewayDecision::Deny { .. } => {
                if matches!(&decision, GatewayDecision::Deny { code, .. } if code != "ROUTE_DENIED")
                    && contract_denial.is_none()
                {
                    contract_denial = Some(decision.clone());
                }
                if first_denial.is_none() {
                    first_denial = Some(decision);
                }
            }
            GatewayDecision::PassThrough => {}
        }
    }
    if let Some(selected) = fallback_selected {
        return selected;
    }
    let mut decision = compatibility_denial
        .or(contract_denial)
        .or(first_denial)
        .unwrap_or_else(|| denied(403, "ROUTE_DENIED"));
    if let GatewayDecision::Deny {
        ref code,
        ref mut detail,
        ..
    } = decision
        && detail.is_none()
        && matches!(code.as_str(), "OPERATION_NOT_GRANTABLE" | "ROUTE_DENIED")
    {
        let active_names: Vec<&str> = capabilities.iter().map(|cap| cap.name.as_str()).collect();
        *detail = inactive_bound_capability_hint(service, agent, &active_names, bindings);
    }
    decision
}

fn inactive_bound_capability_hint(
    service: &ServiceDefinition,
    agent: &str,
    active_capabilities: &[&str],
    bindings: &[ContractBinding],
) -> Option<String> {
    let mut inactive: Vec<&str> = bindings
        .iter()
        .filter(|state| {
            state.agent == agent
                && state.service == service.name
                && !active_capabilities.contains(&state.capability.as_str())
                && service.capabilities.contains_key(&state.capability)
        })
        .map(|state| state.capability.as_str())
        .collect();
    inactive.sort_unstable();
    inactive.dedup();
    if inactive.is_empty() {
        return None;
    }
    let active_label = active_capabilities.join(", ");
    let inactive_label = inactive.join(", ");
    Some(format!(
        "Active capability for {} is {}; saved contract binding exists for unauthorized capability {}.",
        service.name, active_label, inactive_label
    ))
}

#[allow(clippy::too_many_arguments)]
fn select_capability_for_binding(
    service: &ServiceDefinition,
    capability: &Capability,
    agent: &str,
    binding: &TokenBinding,
    bindings: &[ContractBinding],
    issues: &ContractIssues,
    typed: TokenTimestamps,
    endpoint: Option<(&String, &ServiceEndpoint)>,
    auth: Option<&AuthConfig>,
    canonical_path: bool,
    method: &str,
    path: &str,
    git: Option<crate::github_git::GitHubRequest>,
    request: GatewayRequest<'_>,
) -> GatewayDecision {
    if let Some((name, _)) = endpoint
        && (capability.contract.is_none() || service.endpoints.len() > 1)
        && !capability.routes.iter().any(|route| {
            route.endpoint.as_ref() == Some(name)
                && method_matches(method, &route.methods)
                && resource_matches(path, &route.path)
        })
    {
        return denied(403, "ROUTE_DENIED");
    }
    let permitted = match request.route_mode {
        RouteMode::CompiledPolicy(policy) => {
            let decision = policy.evaluate_gateway_request(crate::policy::GatewayRequest {
                service: &service.name,
                capability: &capability.name,
                agent,
                method,
                path,
            });
            if decision.effect != Effect::Allow && decision.matched_resource.is_some() {
                return denied(403, "ROUTE_DENIED");
            }
            decision.effect == Effect::Allow
        }
        RouteMode::LocalFallback => capability.routes.iter().any(|route| {
            method_matches(method, &route.methods) && resource_matches(path, &route.path)
        }),
    };
    if !permitted
        && !matches!(request.route_mode, RouteMode::CompiledPolicy(policy) if policy.native_controls().is_some())
    {
        return denied(403, "ROUTE_DENIED");
    }
    if !canonical_path && permitted {
        return denied(403, "TRANSPORT_PATH_TRICK");
    }
    let mut operation = None;
    if let Some(contract) = &capability.contract
        && contract.is_grantable()
    {
        let state = bindings.iter().enumerate().find(|(_, state)| {
            state.agent == agent
                && state.service == service.name
                && state.capability == capability.name
        });
        let empty_types = TimestampPaths::default();
        let timestamps = state
            .and_then(|(index, _)| issues.annotations.get(index))
            .map_or(&empty_types, |annotation| &annotation.values);
        let mapping_available = !issues.unavailable.contains(&(
            agent.into(),
            service.name.clone(),
            capability.name.clone(),
        ));
        match enforce_request_with_timestamps(
            contract,
            state.map(|(_, state)| state),
            service
                .auth
                .as_ref()
                .map_or("authorization", |auth| auth.header.as_str()),
            request.request,
            BoundValueTypes {
                timestamps,
                mapping_available,
            },
        ) {
            Ok(canonical) => operation = Some(canonical.operation),
            Err(ContractDenial {
                code: ContractCode::ValueCompatibility,
                ..
            }) => {
                return incompatible(GatewayCompatibility::ContractBinding);
            }
            Err(ContractDenial { code, field }) => {
                return GatewayDecision::Deny {
                    status: 403,
                    code: serde_json::to_value(code).unwrap().as_str().unwrap().into(),
                    field,
                    detail: None,
                    strip_headers: Vec::new(),
                };
            }
        }
    }
    let Some(vault_token) = binding.vault_token.as_str().filter(|_| !typed.vault_token) else {
        return incompatible(GatewayCompatibility::VaultReference);
    };
    let Some(account) = binding.account.as_str().filter(|_| !typed.account) else {
        return incompatible(GatewayCompatibility::Account);
    };
    GatewayDecision::Selected {
        credential: Box::new(CredentialSelection {
            missing_route_allow: !permitted,
            authorization_binding: None,
            binding_id: bindings
                .iter()
                .find(|state| {
                    state.agent == agent
                        && state.service == service.name
                        && state.capability == capability.name
                })
                .map(|state| state.binding_id.clone()),
            agent: agent.into(),
            service: service.name.clone(),
            capability: capability.name.clone(),
            vault_token: vault_token.into(),
            account: account.into(),
            auth_kind: auth.map(|auth| auth.kind.clone()),
            auth_header: service
                .auth
                .as_ref()
                .map_or("Authorization", |auth| auth.header.as_str())
                .into(),
            auth_scheme: auth
                .filter(|auth| auth.kind == "bearer")
                .map_or("", |auth| auth.scheme.as_str())
                .into(),
            basic_username: auth
                .filter(|auth| auth.kind == "basic")
                .map(|auth| auth.username.clone()),
            allow_http: auth.is_some_and(|auth| auth.allow_http),
            refresh_on_401: auth.is_some_and(|auth| auth.refresh_on_401),
            risky_route: service
                .risky_routes
                .iter()
                .find(|route| route.matches(method, path))
                .cloned(),
            contract_operation: operation,
            github_git: git,
        }),
    }
}

#[cfg(test)]
mod catalog_tests;

#[cfg(test)]
mod multi_capability_tests {
    use super::*;
    use crate::policy::IssuedAccess;

    fn forge_registry() -> Arc<Registry> {
        let yaml = r#"
schema_version: 1
name: forge
default_host: api.forge.test
auth:
  type: bearer
  header: Authorization
  scheme: Bearer
capabilities:
  read_repo:
    routes:
      - methods: [GET]
        path: /repos/*/*
  create_issue:
    routes:
      - methods: [POST]
        path: /repos/*/*/issues
    contract:
      template: forge.issue_body.v1
      bindings:
        label:
          type: string
      operations:
        - name: create_issue
          request:
            method: POST
            path: /repos/acme/demo/issues
            body:
              allow:
                label:
                  equals_var: label
      enforcement:
        request_shape: enforced
"#;
        Arc::new(Registry::from_sources(&[("forge.yaml".into(), yaml.into())], &[]).unwrap())
    }

    #[test]
    fn compile_gateway_document_fails_closed_on_malformed_capabilities() {
        for bad_caps in [json!("read_repo"), json!([]), json!([""]), json!([123])] {
            let doc = json!({
                "agents": {
                    "worker": {
                        "services": {
                            "forge": {
                                "capability": "read_repo",
                                "capabilities": bad_caps,
                                "token": "sgw_testtoken",
                                "credential": "forge-pat"
                            }
                        }
                    }
                }
            });
            let result =
                compile_gateway_document(doc.as_object().unwrap(), &TimestampPaths::default());
            let err = match result {
                Ok(_) => panic!("expected compile_gateway_document error for `{bad_caps}`"),
                Err(err) => err.to_string(),
            };
            assert!(
                err.contains("capabilities"),
                "expected capabilities error for `{bad_caps}`, got: {err}"
            );
        }

        // Also reject TOML datetime element inside capabilities array via Policy::parse (v2.0).
        let toml_doc = r#"
version = "2.0"

[hosts]
"api.forge.test" = { service = "forge" }

[agents.worker.services.forge]
capability = "read_repo"
capabilities = [2027-01-01T00:00:00Z]
token = "sgw_testtoken"
credential = "forge-pat"
"#;
        assert!(
            crate::policy::Policy::parse(toml_doc, crate::policy::Format::Toml).is_err(),
            "Policy::parse must fail closed on TOML datetime in capabilities"
        );
    }

    #[test]
    fn requires_request_body_covers_extra_capabilities_and_delegated_contracts() {
        let registry = forge_registry();

        // 1. Primary capability is read_repo (no body contract); capabilities array adds create_issue (body contract).
        let doc_extra = json!({
            "hosts": {
                "api.forge.test": {"service": "forge"}
            },
            "agents": {
                "worker": {
                    "services": {
                        "forge": {
                            "capability": "read_repo",
                            "capabilities": ["read_repo", "create_issue"],
                            "credential": "forge-pat"
                        }
                    }
                }
            }
        });
        let with_extra = GatewaySnapshot::from_document(
            doc_extra.as_object().unwrap(),
            true,
            Some(registry.clone()),
        )
        .unwrap();
        let extra_token = with_extra.tokens[0].token.expose_secret().to_owned();
        let extra_headers = vec![("authorization".into(), format!("Bearer {extra_token}"))];
        let extra_request = GatewayRequest {
            identity: TrustedIdentity::Agent("worker"),
            host: "api.forge.test",
            origin: Some("https://api.forge.test:443"),
            route_mode: RouteMode::LocalFallback,
            request: ContractRequest {
                method: "POST",
                target: "/repos/acme/demo/issues",
                headers: &extra_headers,
                body: b"",
            },
        };
        assert!(
            with_extra.requires_request_body(&extra_request),
            "requires_request_body must buffer requests for extra_capabilities contracts"
        );

        // 2. Primary capability is read_repo only; active delegated_contracts authorizes create_issue.
        let doc_single = json!({
            "hosts": {
                "api.forge.test": {"service": "forge"}
            },
            "agents": {
                "worker": {
                    "services": {
                        "forge": {
                            "capability": "read_repo",
                            "credential": "forge-pat"
                        }
                    }
                }
            }
        });
        let mut with_delegated =
            GatewaySnapshot::from_document(doc_single.as_object().unwrap(), true, Some(registry))
                .unwrap();
        let single_token = with_delegated.tokens[0].token.expose_secret().to_owned();
        let single_headers = vec![("authorization".into(), format!("Bearer {single_token}"))];
        let single_request = GatewayRequest {
            identity: TrustedIdentity::Agent("worker"),
            host: "api.forge.test",
            origin: Some("https://api.forge.test:443"),
            route_mode: RouteMode::LocalFallback,
            request: ContractRequest {
                method: "POST",
                target: "/repos/acme/demo/issues",
                headers: &single_headers,
                body: b"",
            },
        };
        assert!(
            !with_delegated.requires_request_body(&single_request),
            "read_repo alone should not require request body buffering"
        );
        let delegated_binding = ContractBinding {
            binding_id: "cb-1".into(),
            agent: "worker".into(),
            service: "forge".into(),
            capability: "create_issue".into(),
            template: "forge.issue_body.v1".into(),
            bound_values: json!({"label": "bug"}).as_object().unwrap().clone(),
            grantable_operations: ["create_issue".into()].into(),
        };
        let issued: IssuedAccess = serde_json::from_value(json!({
            "delegation": "operator-timed",
            "delegation_revision": "operator-timed",
            "reviewer": {"name": "operator", "agent_id": "operator"},
            "beneficiary": {"agent": "worker", "agent_id": "worker", "run_id": "standing"},
            "approval_id": "apr-test-1",
            "policy_revision": "rev-1",
            "expires_at": "2099-01-01T00:00:00Z",
            "option": "persistent",
            "action": {
                "kind": "contract_binding",
                "agent": "worker",
                "service": "forge",
                "capability": "create_issue",
                "authorize_capability": true
            }
        }))
        .unwrap();
        with_delegated.delegated_contracts = vec![(delegated_binding, issued)];
        assert!(
            with_delegated.requires_request_body(&single_request),
            "requires_request_body must buffer requests for authorize_capability delegated contracts"
        );
    }
}
