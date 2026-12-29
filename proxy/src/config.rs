use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};

use hyper::Uri;
use serde::{Deserialize, Serialize};

use crate::{Error, is_reserved};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AgentListener {
    pub agent_id: String,
    pub socket_path: PathBuf,
    /// Trusted source slot for declarations on listeners with arbitrary paths.
    /// Conventional per-agent paths supply their IPv4 source when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
}

impl AgentListener {
    pub(crate) fn source_id(&self) -> Option<String> {
        if let Some(source) = &self.source_id {
            return Some(source.clone());
        }
        if self.socket_path.file_name()?.to_str()? != "proxy.sock" {
            return None;
        }
        let parent = self.socket_path.parent()?.file_name()?.to_str()?;
        let (ip, agent) = parent.split_once('_')?;
        ip.parse::<std::net::Ipv4Addr>().ok()?;
        // Match sockets.parse's existing agent-name expression, including its
        // Python end-anchor acceptance of one final newline. This recognizes a
        // source convention; it does not constrain other configured paths.
        let agent = agent.strip_suffix('\n').unwrap_or(agent);
        let alphanumeric = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
        if agent.is_empty()
            || agent.len() > 63
            || !alphanumeric(agent.as_bytes()[0])
            || !alphanumeric(*agent.as_bytes().last()?)
            || !agent.bytes().all(|byte| alphanumeric(byte) || byte == b'-')
        {
            return None;
        }
        Some(ip.to_owned())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Inspection {
    pub policy_file: PathBuf,
    #[serde(default)]
    pub block_request: bool,
    #[serde(default)]
    pub block_response: bool,
    #[serde(default)]
    pub block_websocket_request: bool,
    #[serde(default)]
    pub block_websocket_response: bool,
}

/// Bounds for operator-approved collaboration rooms. Zero disables the body
/// bound; HTTP, serialized-envelope and broker bounds still apply.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CollaborationConfig {
    #[serde(default = "collaboration_default_max_participants")]
    pub max_participants: usize,
    #[serde(default = "collaboration_default_max_message_bytes")]
    pub max_message_bytes: usize,
    #[serde(default = "collaboration_default_ttl_seconds")]
    pub default_ttl_seconds: i64,
}

impl Default for CollaborationConfig {
    fn default() -> Self {
        Self {
            max_participants: collaboration_default_max_participants(),
            max_message_bytes: collaboration_default_max_message_bytes(),
            default_ttl_seconds: collaboration_default_ttl_seconds(),
        }
    }
}

/// Development configuration. Production CLI selection comes later.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Parsed only from config.toml; never an operator-editable compiled field.
    #[serde(skip)]
    pub native_settings: Option<crate::native_config::Settings>,
    /// Source directory selected by the TOML loader, never a configurable
    /// executable path or an Admin API mutation.
    #[serde(skip)]
    pub native_config_dir: Option<PathBuf>,
    /// Exact TOML source used by native host settings and listener updates.
    #[serde(skip)]
    pub native_config_path: Option<PathBuf>,
    /// Set only by the fresh TOML loader. Compiled JSON remains internal to
    /// existing launchers until their native command owners replace them.
    #[serde(default)]
    pub native_product: bool,
    pub listeners: Vec<AgentListener>,
    /// Operator-owned TCP ingress into an existing listener's policy partition.
    #[serde(default)]
    pub ingress_bindings: Vec<crate::external_ingress::Binding>,
    /// Per-process state directory for credential HMAC and local Agent API
    /// material. The key itself is never part of Config serialization.
    pub data_dir: Option<PathBuf>,
    pub policy_file: Option<PathBuf>,
    /// Explicit development catalog sources, published with native policy.
    /// Both paths are required together; this does not enable HTTP injection.
    pub gateway_builtin_services_dir: Option<PathBuf>,
    pub gateway_services_dir: Option<PathBuf>,
    #[serde(default = "enabled")]
    pub network_guard_enabled: bool,
    #[serde(default = "enabled")]
    pub network_guard_block: bool,
    #[serde(default = "enabled")]
    pub network_guard_homoglyph: bool,
    /// Whether credential detections stop forwarding. The source producer
    /// calls this setting `credguard_block`; retain that spelling as an input
    /// alias while keeping the Rust configuration name explicit.
    #[serde(default = "enabled", alias = "credguard_block")]
    pub credential_guard_block: bool,
    #[serde(default = "enabled")]
    pub circuit_breaker_enabled: bool,
    /// An absent or empty path disables circuit snapshots.
    pub circuit_state_file: Option<PathBuf>,
    #[serde(default = "enabled")]
    pub agent_api_enabled: bool,
    #[serde(default = "enabled")]
    pub test_context_block: bool,
    #[serde(default)]
    pub test_context_inject_declared: bool,
    #[serde(default = "declared_ttl")]
    pub test_context_declared_ttl: serde_json::Value,
    #[serde(default = "enabled")]
    pub sse_streaming_enabled: bool,
    #[serde(default)]
    pub sse_stream_json: bool,
    #[serde(default = "enabled")]
    pub flow_store_enabled: bool,
    #[serde(default = "flow_store_path")]
    pub flow_store_db_path: PathBuf,
    /// Soft targets for the shared operator view. Active flows remain retained.
    #[serde(default = "flow_pruner_max")]
    pub flow_pruner_max: usize,
    #[serde(default = "flow_pruner_max_body_bytes")]
    pub flow_pruner_max_body_bytes: usize,
    #[serde(default)]
    pub resource_diagnostics: crate::operator_stats::resources::Settings,
    /// Development opt-in for the existing separate IPv4-loopback operator API.
    /// Listener and token settings are read at process startup.
    pub admin_port: Option<u16>,
    pub admin_api_token_file: Option<PathBuf>,
    #[serde(default)]
    pub admin_shield_extra_ports: String,
    pub readiness_file: PathBuf,
    /// Caller correlation echoed only in the accepted configuration marker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reload_id: Option<String>,
    /// Development override for the process audit path. Without it, startup
    /// uses SAFEYOLO_LOG_PATH and the production default.
    pub audit_log_path: Option<PathBuf>,
    /// Opt-in pre-egress request logging (`traffic.request`) for environments
    /// that require durable audit records before forwarding begins. By default,
    /// healthy requests emit one consolidated completion record (`traffic.flow`).
    /// Request starts are synced even for quiet hosts. An unavailable audit
    /// sink prevents forwarding in this mode; the default remains asynchronous.
    #[serde(default)]
    pub audit_log_request_start: bool,
    /// Deserialize old generated settings without retaining or using a path.
    #[serde(default, rename = "event_log", skip_serializing)]
    pub retired_event_log: serde::de::IgnoredAny,
    pub parent_proxy: Option<String>,
    /// An empty list applies no agent filter; names match the accepted listener.
    #[serde(default)]
    pub parent_proxy_agents: Vec<String>,
    /// An empty list applies no destination filter to the shared parent.
    #[serde(default)]
    pub parent_proxy_hosts: Vec<String>,
    /// Numeric loopback HTTP endpoints for credential-injecting Service Gateway routes.
    #[serde(default)]
    pub gateway_loopback_endpoints: Vec<SocketAddr>,
    /// Exact hostname selections; an empty agent list applies to all agents.
    #[serde(default)]
    pub target_ip_mappings: Vec<TargetIpMapping>,
    pub upstream_ca_file: Option<PathBuf>,
    pub tls_ca_file: Option<PathBuf>,
    /// Canonical exact entries emitted by the existing CLI's normalize_ignore_hosts.
    #[serde(default)]
    pub ignore_hosts: Vec<String>,
    pub via_token: Option<String>,
    pub inspection: Option<Inspection>,
    #[serde(default)]
    pub collaboration: CollaborationConfig,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TargetIpMapping {
    pub host: String,
    pub ip: IpAddr,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub agents: Vec<String>,
}

fn exact_dns_host(value: &str, field: &str) -> Result<String, Error> {
    let invalid = || format!("{field} entries must be exact DNS hostnames");
    validate_hostname(value).map_err(|_| invalid())?;
    let host = crate::host_names::encode_idna2003(value)?.to_ascii_lowercase();
    validate_hostname(&host).map_err(|_| invalid())?;
    let host = host.strip_suffix('.').unwrap_or(&host);
    if host.contains(':')
        || crate::admin_shield::numeric_address(host).is_some()
        || host
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return Err(invalid().into());
    }
    Ok(host.to_owned())
}

fn enabled() -> bool {
    true
}

fn declared_ttl() -> serde_json::Value {
    serde_json::json!(900)
}

fn flow_store_path() -> PathBuf {
    "/app/logs/flows.sqlite3".into()
}

fn flow_pruner_max() -> usize {
    5000
}

fn flow_pruner_max_body_bytes() -> usize {
    1024 * 1024 * 1024
}

fn collaboration_default_max_participants() -> usize {
    8
}

fn collaboration_default_max_message_bytes() -> usize {
    1_048_576
}

fn collaboration_default_ttl_seconds() -> i64 {
    3600
}

#[derive(Clone)]
pub struct ParentProxy {
    pub host: String,
    pub port: u16,
    pub tls: bool,
    pub destination_hosts: Vec<String>,
}

pub fn authority_port(authority: &hyper::http::uri::Authority, default: u16) -> Result<u16, Error> {
    let value = authority.as_str();
    let port = if value.starts_with('[') {
        value
            .split_once(']')
            .and_then(|(_, suffix)| suffix.strip_prefix(':'))
    } else {
        value.rsplit_once(':').map(|(_, port)| port)
    };
    match port {
        Some(port) => Ok(port.parse::<u16>()?),
        None => Ok(default),
    }
}

impl Config {
    pub fn data_dir(&self) -> PathBuf {
        self.data_dir
            .clone()
            .or_else(|| std::env::var_os("SAFEYOLO_DATA_DIR").map(PathBuf::from))
            .unwrap_or_else(|| "/safeyolo/data".into())
    }

    /// Resolve the source-compatible credential guard mode. A process-wide
    /// SAFEYOLO_BLOCK=true remains the emergency force-block setting; the
    /// credential-specific environment setting takes precedence over the
    /// serialized producer value when present.
    pub(crate) fn credential_guard_block(&self) -> bool {
        if self.native_product {
            return self.credential_guard_block;
        }
        let safe =
            std::env::var_os("SAFEYOLO_BLOCK").and_then(|value| value.to_str().map(str::to_owned));
        let credential =
            std::env::var_os("CREDGUARD_BLOCK").map(|value| value.to_string_lossy().into_owned());
        resolve_credential_guard_block(
            self.credential_guard_block,
            safe.as_deref(),
            credential.as_deref(),
        )
    }

    pub fn read(path: &std::path::Path) -> Result<Self, Error> {
        let config: Self = serde_json::from_slice(&std::fs::read(path)?)?;
        config.validate()?;
        Ok(config)
    }

    pub fn matches_gateway_loopback(&self, scheme: &str, host: &str, port: u16) -> bool {
        scheme == "http"
            && host.parse::<IpAddr>().is_ok_and(|ip| {
                ip.is_loopback()
                    && self
                        .gateway_loopback_endpoints
                        .contains(&SocketAddr::new(ip, port))
            })
    }

    pub fn validate(&self) -> Result<(), Error> {
        if self
            .gateway_loopback_endpoints
            .iter()
            .any(|endpoint| !endpoint.ip().is_loopback() || endpoint.port() == 0)
        {
            return Err(
                "gateway_loopback_endpoints requires numeric loopback addresses with nonzero ports"
                    .into(),
            );
        }
        if let Some(settings) = &self.native_settings {
            settings
                .packet_capture
                .validate(self.admin_port.is_some())?;
        }
        if self.flow_pruner_max == 0 || self.flow_pruner_max_body_bytes == 0 {
            return Err("flow_pruner_max and flow_pruner_max_body_bytes must be positive".into());
        }
        if self.policy_file.is_none() {
            return Err("proxy requires policy_file".into());
        }
        if self.gateway_builtin_services_dir.is_some() != self.gateway_services_dir.is_some() {
            return Err(
                "configure both gateway_builtin_services_dir and gateway_services_dir".into(),
            );
        }
        if self.gateway_builtin_services_dir.is_some() && self.policy_file.is_none() {
            return Err("service catalog requires policy_file".into());
        }
        let mut paths = HashSet::new();
        for listener in &self.listeners {
            if listener.agent_id.is_empty() || !paths.insert(&listener.socket_path) {
                return Err("listeners need an agent identity and a unique socket path".into());
            }
        }
        crate::external_ingress::validate(self)?;
        for path in [&self.readiness_file]
            .into_iter()
            .chain(self.policy_file.iter())
        {
            if !paths.insert(path) {
                return Err("listener, policy and readiness paths must be distinct".into());
            }
        }
        if let Some(token) = &self.via_token
            && (token.is_empty()
                || token.len() > 128
                || !token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+.^_`|~-".contains(&b)))
        {
            return Err("via_token must be one RFC token of at most 128 characters".into());
        }
        self.parent()?;
        let names = self
            .target_ip_mappings
            .iter()
            .map(|mapping| exact_dns_host(&mapping.host, "target_ip_mappings"))
            .collect::<Result<Vec<_>, _>>()?;
        for (index, mapping) in self.target_ip_mappings.iter().enumerate() {
            if mapping.port == Some(0) || mapping.agents.iter().any(|agent| agent.is_empty()) {
                return Err(
                    "target_ip_mappings requires a nonzero port and nonempty agent names".into(),
                );
            }
            for (previous, other) in self.target_ip_mappings[..index].iter().enumerate() {
                if names[index] == names[previous]
                    && mapping.ip != other.ip
                    && (mapping.port.is_none()
                        || other.port.is_none()
                        || mapping.port == other.port)
                    && (mapping.agents.is_empty()
                        || other.agents.is_empty()
                        || mapping
                            .agents
                            .iter()
                            .any(|agent| other.agents.contains(agent)))
                {
                    return Err("target_ip_mappings conflict for an overlapping hostname, port and agent scope".into());
                }
            }
        }
        Ok(())
    }

    pub fn target_ip_for(&self, host: &str, port: u16, agent: Option<&str>) -> Option<IpAddr> {
        self.target_ip_mappings.iter().find_map(|mapping| {
            (mapping.port.is_none_or(|expected| expected == port)
                && (mapping.agents.is_empty()
                    || agent
                        .is_some_and(|agent| mapping.agents.iter().any(|entry| entry == agent)))
                && exact_dns_host(&mapping.host, "target_ip_mappings")
                    .is_ok_and(|name| name.eq_ignore_ascii_case(host.trim_end_matches('.'))))
            .then_some(mapping.ip)
        })
    }

    pub fn parent(&self) -> Result<Option<ParentProxy>, Error> {
        let destination_hosts = self
            .parent_proxy_hosts
            .iter()
            .map(|value| exact_dns_host(value, "parent_proxy_hosts"))
            .collect::<Result<Vec<_>, Error>>()?;
        let Some(value) = self.parent_proxy.as_deref().filter(|v| !v.is_empty()) else {
            return Ok(None);
        };
        let uri: Uri = value.parse()?;
        let scheme = uri
            .scheme_str()
            .ok_or("parent proxy needs HTTP(S) scheme")?;
        if !matches!(scheme, "http" | "https")
            || uri.authority().is_none()
            || uri.authority().unwrap().as_str().contains('@')
            || !matches!(uri.path(), "" | "/")
            || uri.query().is_some()
            || value.contains('#')
        {
            return Err(
                "parent proxy must be an unauthenticated HTTP(S) URL without a path".into(),
            );
        }
        let authority = uri.authority().unwrap();
        let host = authority
            .host()
            .trim_matches(['[', ']'])
            .to_ascii_lowercase();
        if host.is_empty() || is_reserved(&host) {
            return Err("reserved local destinations cannot be parent proxies".into());
        }
        let port = authority_port(authority, if scheme == "https" { 443 } else { 80 })?;
        Ok(Some(ParentProxy {
            host,
            port,
            tls: scheme == "https",
            destination_hosts,
        }))
    }
}

fn resolve_credential_guard_block(
    default: bool,
    safe_global: Option<&str>,
    credential: Option<&str>,
) -> bool {
    if safe_global == Some("true") {
        return true;
    }
    credential
        .map(|value| value.eq_ignore_ascii_case("true"))
        .unwrap_or(default)
}

pub fn validate_hostname(host: &str) -> Result<(), Error> {
    let encoded = crate::host_names::encode_idna2003_cow(host)?;
    crate::host_names::decode_idna2003_cow(encoded.as_bytes())?;
    let labels = encoded.strip_suffix('.').unwrap_or(&encoded);
    let dns = labels.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    });
    let ip = encoded.parse::<std::net::IpAddr>().is_ok()
        || encoded.split_once('%').is_some_and(|(address, scope)| {
            !scope.is_empty()
                && !scope.contains('%')
                && address.parse::<std::net::Ipv6Addr>().is_ok()
        });
    if encoded.len() <= 255 && (dns || ip) {
        Ok(())
    } else {
        Err("invalid request hostname".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn target_ip_mappings_keep_exact_hostname_port_and_agent_scope() {
        let mut source = json!({
            "listeners": [], "policy_file": "policy.toml", "readiness_file": "ready"
        });
        let config: Config = serde_json::from_value(source.clone()).unwrap();
        assert!(config.target_ip_mappings.is_empty());
        assert_eq!(config.target_ip_for("owned.test", 443, Some("alice")), None);
        source["target_ip_mappings"] = json!([
            {"host":"Owned.Test.", "ip":"192.0.2.10", "port":443, "agents":["alice"]},
            {"host":"owned.test", "ip":"2001:db8::10", "port":443, "agents":["bob"]},
            {"host":"owned.test", "ip":"192.0.2.11", "port":8443, "agents":["alice"]},
            {"host":"bücher.example", "ip":"2001:db8::11"}
        ]);
        let config: Config = serde_json::from_value(source.clone()).unwrap();
        config.validate().unwrap();
        assert_eq!(
            config.target_ip_for("owned.test", 443, Some("alice")),
            Some("192.0.2.10".parse().unwrap())
        );
        assert_eq!(
            config.target_ip_for("OWNED.TEST.", 443, Some("bob")),
            Some("2001:db8::10".parse().unwrap())
        );
        assert_eq!(
            config.target_ip_for("owned.test", 8443, Some("alice")),
            Some("192.0.2.11".parse().unwrap())
        );
        assert_eq!(config.target_ip_for("owned.test", 80, Some("alice")), None);
        assert_eq!(config.target_ip_for("other.test", 443, Some("alice")), None);
        assert_eq!(
            config.target_ip_for("owned.test", 443, Some("mallory")),
            None
        );
        assert_eq!(config.target_ip_for("owned.test", 443, None), None);
        assert_eq!(
            config.target_ip_for("xn--bcher-kva.example", 443, None),
            Some("2001:db8::11".parse().unwrap())
        );
    }

    #[test]
    fn target_ip_mappings_reject_invalid_and_conflicting_operator_input() {
        let base = json!({
            "listeners": [], "policy_file": "policy.toml", "readiness_file": "ready"
        });
        for mapping in [
            json!(null),
            json!("owned.test"),
            json!([]),
            json!({"host":"owned.test"}),
            json!({"host":"owned.test", "ip":"other.test"}),
            json!({"host":"owned.test", "ip":123}),
            json!({"host":"owned.test", "ip":"127.0.0.1:443"}),
            json!({"host":"owned.test", "ip":"::1", "agents":"alice"}),
            json!({"host":"owned.test", "ip":"::1", "port":65536}),
            json!({"host":"owned.test", "ip":"::1", "port":"443"}),
        ] {
            let mut source = base.clone();
            source["target_ip_mappings"] = json!([mapping]);
            assert!(
                serde_json::from_value::<Config>(source).is_err(),
                "{mapping}"
            );
        }
        for host in [
            "",
            "*.test",
            "owned.test:443",
            "127.0.0.1",
            "2130706433",
            "::1",
            "owned.test/path",
        ] {
            let mut source = base.clone();
            source["target_ip_mappings"] = json!([{"host":host,"ip":"127.0.0.1"}]);
            assert!(
                serde_json::from_value::<Config>(source)
                    .unwrap()
                    .validate()
                    .is_err(),
                "{host}"
            );
        }
        for scope in [json!({}), json!({"agents":["alice"]}), json!({"port":443})] {
            let mut source = base.clone();
            let mut second = scope;
            second["host"] = json!("OWNED.TEST.");
            second["ip"] = json!("2001:db8::10");
            source["target_ip_mappings"] = json!([
                {"host":"owned.test","ip":"192.0.2.10","port":443,"agents":["alice"]}, second
            ]);
            let config: Config = serde_json::from_value(source).unwrap();
            assert!(
                config
                    .validate()
                    .unwrap_err()
                    .to_string()
                    .contains("conflict")
            );
        }
    }

    #[test]
    fn gateway_loopback_only_matches_explicit_http_endpoints() {
        let mut source = json!({
            "listeners": [], "policy_file": "policy.toml", "readiness_file": "ready",
            "parent_proxy": "http://parent.example:18080"
        });
        let default: Config = serde_json::from_value(source.clone()).unwrap();
        assert!(!default.matches_gateway_loopback("http", "127.0.0.1", 7840));
        source["gateway_loopback_endpoints"] = json!(["127.0.0.1:7840", "[::1]:7841"]);
        let configured: Config = serde_json::from_value(source.clone()).unwrap();
        configured.validate().unwrap();
        assert!(configured.matches_gateway_loopback("http", "127.0.0.1", 7840));
        assert!(configured.matches_gateway_loopback("http", "::1", 7841));
        assert!(!configured.matches_gateway_loopback("https", "127.0.0.1", 7840));
        assert!(!configured.matches_gateway_loopback("http", "127.0.0.1", 7841));
        assert!(!configured.matches_gateway_loopback("http", "localhost", 7840));
        for invalid in ["192.0.2.1:7840", "127.0.0.1:0"] {
            source["gateway_loopback_endpoints"] = json!([invalid]);
            let configured: Config = serde_json::from_value(source.clone()).unwrap();
            assert!(
                configured
                    .validate()
                    .unwrap_err()
                    .to_string()
                    .contains("gateway_loopback_endpoints")
            );
        }
    }

    #[test]
    fn parent_host_filter_defaults_validates_and_serializes() {
        let mut source = json!({
            "listeners": [], "policy_file": "policy.toml",
            "readiness_file": "ready",
            "parent_proxy": "http://parent.example:18080"
        });
        let default: Config = serde_json::from_value(source.clone()).unwrap();
        assert!(default.parent_proxy_hosts.is_empty());
        assert!(
            default
                .parent()
                .unwrap()
                .unwrap()
                .destination_hosts
                .is_empty()
        );
        source["parent_proxy_hosts"] = json!(["Auth.Example.Test.", "bücher.example"]);
        let config: Config = serde_json::from_value(source.clone()).unwrap();
        config.validate().unwrap();
        assert_eq!(
            config.parent().unwrap().unwrap().destination_hosts,
            ["auth.example.test", "xn--bcher-kva.example"]
        );
        assert_eq!(
            serde_json::to_value(&config).unwrap()["parent_proxy_hosts"],
            source["parent_proxy_hosts"]
        );

        for value in [
            "",
            "*",
            "*.example.test",
            ".example.test",
            "a..example.test",
            "a.example.test..",
            "http://a.example.test",
            "a.example.test/path",
            "a.example.test:443",
            "user@a.example.test",
            "a.example.test?x",
            "a.example.test#x",
            " a.example.test",
            "a.example.test ",
            "a%2eexample.test",
            "127.0.0.1",
            "127.0.0.1.",
            "127.1",
            "2130706433",
            "0x7f000001",
            "0x7f.1",
            "0x7f.0x0.0x0.0x1",
            "::1",
            "[::1]",
            "fe80::1%lo",
            "127.0.0.0/8",
            "xn--invalid-",
            "\u{200e}.test",
        ] {
            source["parent_proxy_hosts"] = json!([value]);
            let mut config: Config = serde_json::from_value(source.clone()).unwrap();
            assert!(config.validate().is_err(), "{value:?}");
            config.parent_proxy = None;
            assert!(config.validate().is_err(), "without parent: {value:?}");
        }
        for value in [
            json!(null),
            json!("example.test"),
            json!({}),
            json!([1]),
            json!([null]),
        ] {
            source["parent_proxy_hosts"] = value.clone();
            assert!(
                serde_json::from_value::<Config>(source.clone()).is_err(),
                "{value}"
            );
        }
    }

    #[test]
    fn credential_guard_block_defaults_alias_serializes_and_resolves_values() {
        let base = json!({
            "listeners": [],
            "policy_file": "policy.json",
            "readiness_file": "ready",});
        let default: Config = serde_json::from_value(base.clone()).unwrap();
        assert!(default.credential_guard_block);
        let mut alias = base;
        alias["credguard_block"] = json!(false);
        let aliased: Config = serde_json::from_value(alias).unwrap();
        assert!(!aliased.credential_guard_block);
        let serialized = serde_json::to_value(&aliased).unwrap();
        assert_eq!(serialized["credential_guard_block"], false);
        assert!(serialized.get("credguard_block").is_none());

        assert!(resolve_credential_guard_block(true, None, None));
        assert!(!resolve_credential_guard_block(true, None, Some("false")));
        assert!(resolve_credential_guard_block(false, None, Some("TrUe")));
        assert!(!resolve_credential_guard_block(
            false,
            Some("TRUE"),
            Some("false")
        ));
        assert!(resolve_credential_guard_block(
            false,
            Some("true"),
            Some("false")
        ));
        assert!(!resolve_credential_guard_block(
            true,
            Some("1"),
            Some("false")
        ));
    }
}
