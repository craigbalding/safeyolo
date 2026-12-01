//! Fresh operator configuration compiled into the existing native runtime.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Config, Error};

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub linux: Option<crate::linux_host::Settings>,
    pub onepassword_executable: Option<PathBuf>,
    pub preferred_credential_source: Option<CredentialSource>,
    pub protected_host_directories: Vec<PathBuf>,
    pub capture: Capture,
    pub trace: Trace,
    pub observations: crate::observations::Limits,
    pub packet_capture: crate::packet_capture::Settings,
    pub audit: Audit,
    pub agent_launcher: AgentLauncher,
    pub desktop: Desktop,
    pub command_centre: CommandCentre,
    pub web: Web,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CredentialSource {
    Local,
    Onepassword,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Capture {
    pub max_request_body_bytes: i64,
    pub max_response_body_bytes: i64,
    pub preview_text_chars: i64,
    pub compress_bodies: bool,
    pub queue_max: i64,
}
impl Default for Capture {
    fn default() -> Self {
        Self {
            max_request_body_bytes: 1_048_576,
            max_response_body_bytes: 4_194_304,
            preview_text_chars: 8192,
            compress_bodies: true,
            queue_max: 500,
        }
    }
}
impl Capture {
    pub(crate) fn store_settings(&self) -> crate::flow_store::Settings {
        crate::flow_store::Settings {
            max_request_body_bytes: self.max_request_body_bytes.into(),
            max_response_body_bytes: self.max_response_body_bytes.into(),
            preview_text_chars: self.preview_text_chars.into(),
            compress_bodies: crate::circuits::CircuitValue::Bool(self.compress_bodies),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Trace {
    pub ttl_s: i64,
    pub global_max: i64,
    pub per_agent_max: i64,
    pub steps_max: i64,
    pub details_max_bytes: i64,
}
impl Default for Trace {
    fn default() -> Self {
        Self {
            ttl_s: 300,
            global_max: 1000,
            per_agent_max: 200,
            steps_max: 128,
            details_max_bytes: 4096,
        }
    }
}
impl Trace {
    pub(crate) fn store_settings(&self) -> crate::trace::Settings {
        crate::trace::Settings {
            ttl_s: self.ttl_s.into(),
            global_max: self.global_max.into(),
            per_agent_max: self.per_agent_max.into(),
            steps_max: self.steps_max.into(),
            details_max_bytes: self.details_max_bytes.into(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Audit {
    pub queue_max: i64,
    pub max_bytes: i64,
    pub backups: i64,
}
impl Default for Audit {
    fn default() -> Self {
        Self {
            queue_max: 10000,
            max_bytes: 50_000_000,
            backups: 5,
        }
    }
}
impl Audit {
    pub(crate) fn writer_settings(&self) -> crate::audit::Settings {
        crate::audit::Settings {
            max_queue: self.queue_max.into(),
            max_bytes: self.max_bytes.into(),
            backups: self.backups.into(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentLauncher {
    pub default: Option<String>,
    pub tmux_session: String,
}
impl Default for AgentLauncher {
    fn default() -> Self {
        Self {
            default: None,
            tmux_session: "safeyolo".into(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Desktop {
    pub size: String,
    pub present_host_port: u16,
}
impl Default for Desktop {
    fn default() -> Self {
        Self {
            size: "auto".into(),
            present_host_port: 0,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct CommandCentre {
    pub enabled: bool,
    pub events_port: u16,
    pub share: String,
    pub tailnet_admin_port: u16,
    pub tailnet_events_port: u16,
}
impl Default for CommandCentre {
    fn default() -> Self {
        Self {
            enabled: false,
            events_port: 9091,
            share: "local".into(),
            tailnet_admin_port: 9443,
            tailnet_events_port: 9444,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Web {
    pub host: String,
    pub port: u16,
    pub tailnet_enabled: bool,
    pub tailnet_port: u16,
}
impl Default for Web {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".into(),
            port: 8081,
            tailnet_enabled: false,
            tailnet_port: 443,
        }
    }
}

/// All relative paths belong to the directory containing config.toml. The
/// runtime's JSON struct remains an internal representation, not another file
/// the operator must maintain.
pub fn read(path: &Path) -> Result<Config, Error> {
    if path.extension().and_then(|value| value.to_str()) != Some("toml") {
        return Err("configuration requires config.toml".into());
    }
    from_source(path, &std::fs::read_to_string(path)?)
}

pub(crate) fn from_source(path: &Path, source: &str) -> Result<Config, Error> {
    // Resolve config aliases before deriving listener and runtime paths.
    crate::instance::validate_config_path(path)?;
    let path = path.canonicalize()?;
    let root = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut value = crate::policy::parse_toml_document(source)?;
    let fields = value
        .as_object_mut()
        .ok_or("configuration must be a table")?;
    // Ignore the retired diagnostic path in already-generated configurations.
    // Historical files stay on disk; all new events use audit_log_path.
    fields.shift_remove("event_log");
    // Earlier init commands wrote this map path. Ignore it without reading
    // the retired file; accepted listener configuration now owns identity.
    fields.shift_remove("agent_map_file");
    for key in [
        "addons",
        "native_product",
        "network_guard_enabled",
        "network_guard_block",
        "network_guard_homoglyph",
        "credential_guard_block",
        "credguard_block",
        "circuit_breaker_enabled",
        "test_context_block",
        "test_context_inject_declared",
        "test_context_declared_ttl",
        "inspection",
        "modes",
        "proxy",
        "backend",
        "rust_config",
        "required",
    ] {
        if fields.contains_key(key) {
            return Err(format!(
                "config.toml: unsupported field '{key}'; use named controls in policy.toml and runtime keys"
            )
            .into());
        }
    }
    let mut settings = serde_json::Map::new();
    for key in [
        "capture",
        "trace",
        "observations",
        "packet_capture",
        "audit",
        "agent_launcher",
        "desktop",
        "command_centre",
        "web",
        "onepassword_executable",
        "preferred_credential_source",
        "protected_host_directories",
        "linux",
    ] {
        if let Some(value) = fields.shift_remove(key) {
            settings.insert(key.into(), value);
        }
    }
    let mut settings: Settings = serde_json::from_value(Value::Object(settings))
        .map_err(|error| format!("config.toml settings: {error}"))?;
    for path in [
        &mut settings.packet_capture.file,
        &mut settings.packet_capture.secrets_token_file,
    ]
    .into_iter()
    .flatten()
    {
        if !path.is_absolute() {
            *path = root.join(&*path);
        }
    }
    if let Some(linux) = &settings.linux {
        linux.validate()?;
    }
    for directory in &mut settings.protected_host_directories {
        let path = if directory.is_absolute() {
            directory.clone()
        } else {
            root.join(&*directory)
        };
        if directory.as_os_str().is_empty() {
            return Err("protected_host_directories must contain nonempty paths".into());
        }
        *directory = resolve_protected_directory(&path)?;
    }
    if settings
        .onepassword_executable
        .as_ref()
        .is_some_and(|path| !path.is_absolute())
    {
        return Err("onepassword_executable must be an absolute host path".into());
    }
    for (key, default) in [
        ("data_dir", "data"),
        ("policy_file", "policy.toml"),
        ("admin_api_token_file", "data/admin_token"),
        ("readiness_file", "data/ready.json"),
        ("audit_log_path", "logs/audit.jsonl"),
        ("flow_store_db_path", "logs/flows.sqlite3"),
        ("circuit_state_file", "data/circuits.json"),
        ("gateway_builtin_services_dir", "builtin-services"),
        ("gateway_services_dir", "services"),
    ] {
        fields.entry(key).or_insert_with(|| json!(default));
    }
    fields.entry("admin_port").or_insert_with(|| json!(9090));
    fields.entry("listeners").or_insert_with(|| json!([]));
    for key in [
        "data_dir",
        "policy_file",
        "admin_api_token_file",
        "readiness_file",
        "audit_log_path",
        "flow_store_db_path",
        "circuit_state_file",
        "gateway_builtin_services_dir",
        "gateway_services_dir",
        "upstream_ca_file",
        "tls_ca_file",
    ] {
        if let Some(value) = fields.get_mut(key) {
            resolve_path(value, root, key)?;
        }
    }
    if let Some(listeners) = fields.get_mut("listeners").and_then(Value::as_array_mut) {
        for listener in listeners {
            if let Some(value) = listener.get_mut("socket_path") {
                resolve_path(value, root, "listeners.socket_path")?;
            }
        }
    }
    let mut config: Config = serde_json::from_value(value)?;
    config.native_product = true;
    config.native_settings = Some(settings);
    config.native_config_dir = Some(root.canonicalize()?);
    config.native_config_path = Some(path);
    crate::instance::validate_config(&config)?;
    config.validate()?;
    Ok(config)
}

fn resolve_path(value: &mut Value, root: &Path, field: &str) -> Result<(), Error> {
    let text = value
        .as_str()
        .ok_or_else(|| format!("{field} must be a path string"))?;
    if !text.is_empty() {
        let path = PathBuf::from(text);
        if path.is_relative() {
            *value = serde_json::to_value(root.join(path))?;
        }
    }
    Ok(())
}

/// Resolve existing symlinks without requiring the designated directory to
/// exist. Missing components still obey parent-directory path semantics.
pub(crate) fn resolve_protected_directory(path: &Path) -> Result<PathBuf, Error> {
    fn resolve(path: &Path, symlinks: &mut usize) -> std::io::Result<PathBuf> {
        use std::{fs, path::Component};
        let mut resolved = if path.is_absolute() {
            PathBuf::new()
        } else {
            std::env::current_dir()?.canonicalize()?
        };
        for component in path.components() {
            match component {
                Component::ParentDir => {
                    resolved.pop();
                }
                Component::CurDir => {}
                _ => {
                    resolved.push(component);
                    match resolved.canonicalize() {
                        Ok(path) => resolved = path,
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            match fs::symlink_metadata(&resolved) {
                                Ok(metadata) if metadata.is_symlink() => {
                                    *symlinks += 1;
                                    if *symlinks > 40 {
                                        return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
                                    }
                                    let target = fs::read_link(&resolved)?;
                                    resolved.pop();
                                    resolved = resolve(&resolved.join(target), symlinks)?;
                                }
                                Ok(_) => return Err(error),
                                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                                Err(error) => return Err(error),
                            }
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
        }
        Ok(resolved)
    }
    if path.as_os_str().is_empty() {
        return Err("protected directory path must not be empty".into());
    }
    resolve(path, &mut 0).map_err(|error| {
        format!(
            "cannot resolve protected host directory {}: {error}",
            path.display()
        )
        .into()
    })
}

/// Publish only the operator's selected extra-mount protection. The listener
/// lock serializes this edit with the existing native configuration writer.
pub(crate) async fn protect_directory(path: &Path, protect: bool) -> Result<Vec<PathBuf>, Error> {
    use std::fs;
    let lock = crate::host_platform::config_dir().join("data/native-listeners.lock");
    let _lock =
        tokio::task::spawn_blocking(move || crate::host_platform::lock_host_state(&lock)).await??;
    let config = crate::host_platform::config_path();
    let mut directories = host_settings()?.protected_host_directories;
    let path = resolve_protected_directory(path)?;
    if protect {
        if directories.contains(&path) {
            return Ok(directories);
        }
        directories.push(path);
    } else {
        directories.retain(|directory| directory != &path);
    }
    let mut document: toml_edit::DocumentMut = fs::read_to_string(&config)?.parse()?;
    let mut array = toml_edit::Array::new();
    for directory in &directories {
        array.push(
            directory
                .to_str()
                .ok_or("protected directory path must be UTF-8")?,
        );
    }
    document["protected_host_directories"] = toml_edit::value(array);
    publish_host_settings(&config, &document)?;
    Ok(directories)
}

pub(crate) async fn set_agent_launcher(
    launcher: Option<&str>,
    session: Option<&str>,
) -> Result<AgentLauncher, Error> {
    let lock = crate::host_platform::config_dir().join("data/native-listeners.lock");
    let _lock =
        tokio::task::spawn_blocking(move || crate::host_platform::lock_host_state(&lock)).await??;
    let config = crate::host_platform::config_path();
    let mut document: toml_edit::DocumentMut = std::fs::read_to_string(&config)?.parse()?;
    if let Some(launcher) = launcher {
        if launcher.is_empty() {
            if let Some(table) = document
                .get_mut("agent_launcher")
                .and_then(toml_edit::Item::as_table_like_mut)
            {
                table.remove("default");
            }
        } else {
            document["agent_launcher"]["default"] = toml_edit::value(launcher);
        }
    }
    if let Some(session) = session {
        if session.is_empty() || session.contains(['.', ':']) {
            return Err("Supply a tmux session name without '.' or ':'.".into());
        }
        document["agent_launcher"]["tmux_session"] = toml_edit::value(session);
    }
    publish_host_settings(&config, &document)?;
    Ok(host_settings()?.agent_launcher)
}

/// A source preference is configuration, never a secret or an access grant.
pub async fn set_credential_source(config: &Path, source: CredentialSource) -> Result<(), Error> {
    let lock = config
        .parent()
        .ok_or("configuration has no directory")?
        .join("data/native-listeners.lock");
    let _lock =
        tokio::task::spawn_blocking(move || crate::host_platform::lock_host_state(&lock)).await??;
    let mut document: toml_edit::DocumentMut = std::fs::read_to_string(config)?.parse()?;
    document["preferred_credential_source"] = toml_edit::value(match source {
        CredentialSource::Local => "local",
        CredentialSource::Onepassword => "onepassword",
    });
    publish_host_settings(config, &document)
}

fn publish_host_settings(config: &Path, document: &toml_edit::DocumentMut) -> Result<(), Error> {
    use std::{fs, io::Write};
    let parent = config.parent().ok_or("configuration has no parent")?;
    let mut temporary = tempfile::Builder::new()
        .suffix(".toml")
        .tempfile_in(parent)?;
    temporary.write_all(document.to_string().as_bytes())?;
    read(temporary.path())?;
    temporary
        .as_file()
        .set_permissions(fs::metadata(config)?.permissions())?;
    temporary.as_file().sync_all()?;
    temporary.persist(config)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

/// Native host readers share the same file and type checks as proxy startup.
/// Missing configuration uses built-in launcher defaults; malformed input is
/// an error. No config.yaml or generated document is a fallback source.
pub(crate) fn host_settings() -> Result<Settings, Error> {
    let path = crate::host_platform::config_path();
    match std::fs::metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
        Err(error) => Err(error.into()),
        Ok(_) => read(&path)?
            .native_settings
            .ok_or_else(|| "settings are missing".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn host_consumers_keep_the_exact_toml_source_and_distinct_instance_roots() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        for (root, selected) in [(a.path(), "tmux-pane"), (b.path(), "supervisor")] {
            std::fs::write(
                root.join("config.toml"),
                "[agent_launcher]\ndefault='tmux-window'\n",
            )
            .unwrap();
            std::fs::write(
                root.join("selected.toml"),
                format!("[agent_launcher]\ndefault='{selected}'\n"),
            )
            .unwrap();
        }
        let check = |root: PathBuf, expected: &'static str| async move {
            let path = read(&root.join("selected.toml"))
                .unwrap()
                .native_config_path
                .unwrap();
            crate::host_platform::in_config(path.clone(), async {
                tokio::task::yield_now().await;
                assert_eq!(
                    crate::host_platform::config_dir(),
                    root.canonicalize().unwrap()
                );
                assert_eq!(crate::host_platform::config_path(), path);
                assert_eq!(
                    host_settings().unwrap().agent_launcher.default.as_deref(),
                    Some(expected)
                );
            })
            .await;
        };
        tokio::join!(
            check(a.path().to_owned(), "tmux-pane"),
            check(b.path().to_owned(), "supervisor")
        );
        std::fs::write(
            a.path().join("selected.toml"),
            "[agent_launcher]\ndefault=17\n",
        )
        .unwrap();
        crate::host_platform::in_config(a.path().join("selected.toml"), async {
            assert!(host_settings().is_err());
        })
        .await;
    }

    #[test]
    fn native_installation_root_comes_only_from_the_configuration_path() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.toml");
        std::fs::write(&path, "admin_port=0\n").unwrap();
        let config = read(&path).unwrap();
        assert_eq!(
            config.native_config_dir,
            Some(directory.path().canonicalize().unwrap())
        );
        assert!(
            serde_json::to_value(&config)
                .unwrap()
                .get("native_config_dir")
                .is_none()
        );
        std::fs::write(&path, "native_config_dir='/another/instance'\n").unwrap();
        assert!(
            read(&path)
                .unwrap_err()
                .to_string()
                .contains("native_config_dir")
        );
    }

    #[test]
    fn config_aliases_keep_listener_and_runtime_paths_consistent() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("instance");
        std::fs::create_dir(&root).unwrap();
        let path = root.join("config.toml");
        std::fs::write(
            &path,
            "admin_port=0\n[[listeners]]\nagent_id='mobile'\nsocket_path='mobile.sock'\n",
        )
        .unwrap();
        let alias = directory.path().join("config-alias");
        std::os::unix::fs::symlink(&root, &alias).unwrap();
        let file_alias = directory.path().join("selected.toml");
        std::os::unix::fs::symlink(&path, &file_alias).unwrap();
        let root = root.canonicalize().unwrap();
        for selected in [path, alias.join("config.toml"), file_alias] {
            let config = read(&selected).unwrap();
            assert_eq!(config.native_config_dir, Some(root.clone()));
            assert_eq!(config.native_config_path, Some(root.join("config.toml")));
            assert_eq!(config.listeners[0].socket_path, root.join("mobile.sock"));
            assert_eq!(config.data_dir, Some(root.join("data")));
            assert_eq!(config.readiness_file, root.join("data/ready.json"));
        }
    }

    #[test]
    fn fresh_loader_keeps_nondefault_settings_and_resolves_runtime_paths() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let path = directory.path().join("config.toml");
        std::fs::write(
            &path,
            r#"
data_dir="state"
policy_file="permissions.toml"
admin_port=19090
admin_api_token_file="state/operator-token"
readiness_file="state/ready-marker.json"
audit_log_path="records/security.jsonl"
event_log="records/diagnostics.jsonl"
agent_map_file="retired-map.json"
circuit_state_file="state/circuit-state.json"
reload_id="owned-reload"
parent_proxy="http://127.0.0.1:18080"
parent_proxy_agents=["alice"]
parent_proxy_hosts=["Auth.Example.Test.", "bücher.example"]
upstream_ca_file="certs/upstream.pem"
tls_ca_file="certs/signing.pem"
gateway_builtin_services_dir="builtin"
gateway_services_dir="services"
agent_api_enabled=false
sse_streaming_enabled=false
sse_stream_json=true
flow_store_enabled=false
flow_store_db_path="records/flows.sqlite3"
flow_pruner_max=7
flow_pruner_max_body_bytes=11
admin_shield_extra_ports="19091"
ignore_hosts=["example.invalid:443"]
via_token="owned"
[[listeners]]
agent_id="alice"
socket_path="state/alice.sock"
source_id="10.0.0.2"
[collaboration]
max_participants=3
max_message_bytes=0
default_ttl_seconds=17
[capture]
max_request_body_bytes=2
max_response_body_bytes=3
preview_text_chars=4
compress_bodies=false
queue_max=6
[observations]
items=17
bytes=32768
[trace]
ttl_s=10
global_max=11
per_agent_max=12
steps_max=13
details_max_bytes=14
[audit]
queue_max=15
max_bytes=16
backups=2
[agent_launcher]
default="tmux-window"
tmux_session="owned"
[desktop]
size="640x480"
present_host_port=19590
[command_centre]
enabled=true
events_port=19091
share="tailnet"
tailnet_admin_port=19443
tailnet_events_port=19444
[web]
host="localhost"
port=18081
tailnet_enabled=true
tailnet_port=8443
"#,
        )
        .unwrap();
        // Normal native loading does not inspect these old files.
        std::fs::create_dir(directory.path().join("addons.yaml")).unwrap();
        std::fs::write(directory.path().join("config.yaml"), "not: [").unwrap();
        let config = read(&path).unwrap();
        assert_eq!(config.data_dir, Some(root.join("state")));
        assert_eq!(config.policy_file, Some(root.join("permissions.toml")));
        assert_eq!(
            config.listeners[0].socket_path,
            root.join("state/alice.sock")
        );
        assert_eq!(config.listeners[0].source_id.as_deref(), Some("10.0.0.2"));
        assert_eq!(config.admin_port, Some(19090));
        assert_eq!(
            config.parent_proxy.as_deref(),
            Some("http://127.0.0.1:18080")
        );
        assert_eq!(config.parent_proxy_agents, ["alice"]);
        assert_eq!(
            config.parent_proxy_hosts,
            ["Auth.Example.Test.", "bücher.example"]
        );
        assert_eq!(
            config.parent().unwrap().unwrap().destination_hosts,
            ["auth.example.test", "xn--bcher-kva.example"]
        );
        for (actual, expected) in [
            (&config.admin_api_token_file, "state/operator-token"),
            (&config.audit_log_path, "records/security.jsonl"),
            (&config.circuit_state_file, "state/circuit-state.json"),
            (&config.upstream_ca_file, "certs/upstream.pem"),
            (&config.tls_ca_file, "certs/signing.pem"),
            (&config.gateway_builtin_services_dir, "builtin"),
            (&config.gateway_services_dir, "services"),
        ] {
            assert_eq!(actual.as_ref().unwrap(), &root.join(expected));
        }
        assert_eq!(config.readiness_file, root.join("state/ready-marker.json"));
        assert!(
            serde_json::to_value(&config)
                .unwrap()
                .get("event_log")
                .is_none()
        );
        assert!(!directory.path().join("records/diagnostics.jsonl").exists());
        assert!(
            serde_json::to_value(&config)
                .unwrap()
                .get("agent_map_file")
                .is_none()
        );
        assert!(!directory.path().join("retired-map.json").exists());
        assert_eq!(config.reload_id.as_deref(), Some("owned-reload"));
        assert!(
            !config.agent_api_enabled && !config.sse_streaming_enabled && config.sse_stream_json
        );
        assert!(!config.flow_store_enabled);
        assert_eq!(
            config.flow_store_db_path,
            root.join("records/flows.sqlite3")
        );
        assert_eq!(
            (config.flow_pruner_max, config.flow_pruner_max_body_bytes),
            (7, 11)
        );
        assert_eq!(config.admin_shield_extra_ports, "19091");
        assert_eq!(config.ignore_hosts, ["example.invalid:443"]);
        assert_eq!(config.via_token.as_deref(), Some("owned"));
        assert_eq!(config.collaboration.max_participants, 3);
        assert_eq!(config.collaboration.max_message_bytes, 0);
        assert_eq!(config.collaboration.default_ttl_seconds, 17);
        let settings = config.native_settings.unwrap();
        let capture = settings.capture.store_settings();
        assert_eq!(capture.max_request_body_bytes, 2);
        assert_eq!(capture.max_response_body_bytes, 3);
        assert_eq!(capture.preview_text_chars, 4);
        assert_eq!(
            capture.compress_bodies,
            crate::circuits::CircuitValue::Bool(false)
        );
        assert_eq!(settings.capture.queue_max, 6);
        assert_eq!(settings.observations.items, 17);
        assert_eq!(settings.observations.bytes, 32768);
        let trace = settings.trace.store_settings();
        assert_eq!(trace.ttl_s, 10);
        assert_eq!(trace.global_max, 11.into());
        assert_eq!(trace.per_agent_max, 12.into());
        assert_eq!(trace.steps_max, 13.into());
        assert_eq!(trace.details_max_bytes, 14.into());
        let audit = settings.audit.writer_settings();
        assert_eq!(audit.max_queue, 15.into());
        assert_eq!(audit.max_bytes, 16.into());
        assert_eq!(audit.backups, 2.into());
        assert_eq!(
            settings.agent_launcher.default.as_deref(),
            Some("tmux-window")
        );
        assert_eq!(settings.agent_launcher.tmux_session, "owned");
        assert_eq!(
            (
                settings.desktop.size.as_str(),
                settings.desktop.present_host_port
            ),
            ("640x480", 19590)
        );
        assert!(settings.command_centre.enabled && settings.web.tailnet_enabled);
        assert_eq!(settings.command_centre.events_port, 19091);
        assert_eq!(settings.command_centre.share, "tailnet");
        assert_eq!(
            (
                settings.command_centre.tailnet_admin_port,
                settings.command_centre.tailnet_events_port
            ),
            (19443, 19444)
        );
        assert_eq!(
            (
                settings.web.host.as_str(),
                settings.web.port,
                settings.web.tailnet_port
            ),
            ("localhost", 18081, 8443)
        );
        // Retain the existing capture owner's negative slice semantics and
        // the recorder's nonpositive unbounded queue setting.
        std::fs::write(
            &path,
            "[capture]\nmax_response_body_bytes=-1\npreview_text_chars=-2\nqueue_max=-1\n",
        )
        .unwrap();
        let capture = read(&path).unwrap().native_settings.unwrap().capture;
        assert_eq!(capture.store_settings().max_response_body_bytes, -1);
        assert_eq!(capture.store_settings().preview_text_chars, -2);
        assert_eq!(capture.queue_max, -1);
    }

    #[test]
    fn native_configuration_rejects_old_owners_and_wrong_setting_types() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.toml");
        for (source, field) in [
            ("[addons]\n", "addons"),
            ("[modes]\n", "modes"),
            ("[proxy]\n", "proxy"),
            ("network_guard_block=false", "network_guard_block"),
            ("[capture]\ncompress_bodies='false'", "boolean"),
            ("[capture]\nqueue_max=1.5", "number"),
            ("[trace]\nsteps_max=1.2", "number"),
            ("[command_centre]\nevents_port=70000", "number"),
            ("[desktop]\nsize=42", "string"),
            ("[audit]\nunknown=1", "unknown"),
            ("data_dir=42", "data_dir"),
            ("[listeners]\nagent_id='alice'", "sequence"),
            ("parent_proxy_hosts='example.test'", "sequence"),
            ("parent_proxy_hosts=[42]", "string"),
            (
                "parent_proxy_hosts=['*.example.test']",
                "parent_proxy_hosts",
            ),
            (
                "parent_proxy_hosts=['example.test:443']",
                "parent_proxy_hosts",
            ),
        ] {
            std::fs::write(&path, source).unwrap();
            let error = read(&path).unwrap_err().to_string();
            assert!(error.contains(field), "{source}: {error}");
        }
    }
}
