//! Configured agents in the host-owned policy.toml.

use std::{
    fs::File,
    io::Write,
    path::{Path, PathBuf},
    str::FromStr,
};

use serde_json::Value;
use toml_edit::{DocumentMut, Item, value};

use crate::Error;

pub const DEFAULT_CPUS: i64 = 4;
pub const DEFAULT_VMCORE_MEMORY_MB: i64 = 128;

pub const CONFIGURATION_FIELDS: &[&str] = &[
    "agent_id",
    "folder",
    "launcher",
    "host_script",
    "authentication",
    "cpus",
    "memory_mb",
    "kfence_sample_interval_ms",
    "vmcore",
    "vmcore_directory",
    "vmcore_memory_mb",
    "rootfs_overlay",
    "nested_docker",
    "user_default_args",
    "mounts",
    "disks",
    "dangerously_allow_unowned",
    "network_slot",
    "tailnet_port",
    "lifecycle",
];

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Agent {
    #[serde(skip_deserializing)]
    pub name: String,
    #[serde(rename(deserialize = "agent_id"))]
    pub id: String,
    pub folder: Option<String>,
    pub launcher: Option<String>,
    pub host_script: Option<String>,
    pub authentication: Option<String>,
    pub cpus: Option<i64>,
    pub memory_mb: Option<i64>,
    pub kfence_sample_interval_ms: Option<i64>,
    #[serde(default)]
    pub vmcore: bool,
    pub vmcore_directory: Option<String>,
    pub vmcore_memory_mb: Option<i64>,
    pub rootfs_overlay: Option<String>,
    #[serde(default)]
    pub nested_docker: bool,
    #[serde(default)]
    pub user_default_args: Vec<String>,
    #[serde(default)]
    pub mounts: Vec<String>,
    #[serde(default)]
    pub disks: Vec<String>,
    #[serde(default)]
    pub dangerously_allow_unowned: bool,
    pub lifecycle: Option<crate::host_lifecycle::scheduled::Configuration>,
}

impl Agent {
    /// Project only host metadata from an already parsed active agent entry.
    /// Permissions and credentials are not fields of this type.
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "Consumers migrate in the separate #2096 children."
        )
    )]
    pub fn from_active(name: &str, fields: &Value) -> Result<Self, Error> {
        let mut agent = <Self as serde::Deserialize>::deserialize(fields)?;
        agent.name = name.to_owned();
        agent.validate_configuration()?;
        if let Some(lifecycle) = fields.get("lifecycle") {
            agent.lifecycle = Some(crate::host_lifecycle::scheduled::configuration(lifecycle)?);
        }
        Ok(agent)
    }

    fn validate_configuration(&self) -> Result<(), Error> {
        if self.cpus.is_some_and(|value| value <= 0) {
            return Err("agent cpus must be a positive integer".into());
        }
        if self.memory_mb.is_some_and(|value| value <= 0) {
            return Err("agent memory_mb must be a positive integer".into());
        }
        if self
            .authentication
            .as_deref()
            .is_some_and(|mode| !matches!(mode, "client" | "host-vault"))
        {
            return Err("agent authentication must be client or host-vault".into());
        }
        if self
            .kfence_sample_interval_ms
            .is_some_and(|value| value < 0)
        {
            return Err("agent kfence_sample_interval_ms must be a nonnegative integer".into());
        }
        if self.vmcore_memory_mb.is_some_and(|value| value <= 0) {
            return Err("agent vmcore_memory_mb must be a positive integer".into());
        }
        if self.vmcore && self.vmcore_directory.as_deref().is_none_or(str::is_empty) {
            return Err(
                "vmcore capture needs --vmcore-directory for its private durable output".into(),
            );
        }
        if self.vmcore
            && self.vmcore_memory_mb.unwrap_or(DEFAULT_VMCORE_MEMORY_MB)
                >= self.memory_mb.unwrap_or(4096)
        {
            return Err("capture memory must be smaller than the VM's total memory".into());
        }
        crate::host_boot::validate_disks_and_mounts(&self.disks, &self.mounts)?;
        Ok(())
    }

    pub fn from_item(name: String, item: &Item) -> Result<Self, Error> {
        Self::definition(name, item, true)
    }

    fn definition(name: String, item: &Item, require_identity: bool) -> Result<Self, Error> {
        let table = item
            .as_table_like()
            .ok_or("agent metadata must be a TOML table")?;
        for key in [
            "agent_id",
            "folder",
            "launcher",
            "host_script",
            "authentication",
            "rootfs_overlay",
            "vmcore_directory",
        ] {
            if table.get(key).is_some_and(|item| item.as_str().is_none()) {
                return Err(format!("agent {key} must be a string").into());
            }
        }
        if table
            .get("cpus")
            .is_some_and(|item| item.as_integer().is_none())
        {
            return Err("agent cpus must be a positive integer".into());
        }
        if table
            .get("memory_mb")
            .is_some_and(|item| item.as_integer().is_none())
        {
            return Err("agent memory_mb must be a positive integer".into());
        }
        for key in ["dangerously_allow_unowned", "nested_docker", "vmcore"] {
            if table.get(key).is_some_and(|item| item.as_bool().is_none()) {
                return Err(format!("{key} must be a Boolean").into());
            }
        }
        let string = |key| table.get(key).and_then(Item::as_str).map(str::to_owned);
        if table
            .get("kfence_sample_interval_ms")
            .is_some_and(|item| item.as_integer().is_none())
        {
            return Err("agent kfence_sample_interval_ms must be a nonnegative integer".into());
        }
        let integer = |key| table.get(key).and_then(Item::as_integer);
        if table
            .get("vmcore_memory_mb")
            .is_some_and(|item| item.as_integer().is_none())
        {
            return Err("agent vmcore_memory_mb must be a positive integer".into());
        }
        let vmcore = table.get("vmcore").and_then(Item::as_bool).unwrap_or(false);
        let strings = |key| -> Result<Vec<String>, Error> {
            let Some(item) = table.get(key) else {
                return Ok(Vec::new());
            };
            let array = item
                .as_array()
                .ok_or("agent list metadata must be an array")?;
            array
                .iter()
                .map(|value| {
                    value
                        .as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| "agent list metadata must contain strings".into())
                })
                .collect()
        };
        let agent = Self {
            name,
            id: match string("agent_id") {
                Some(id) => id,
                None if !require_identity => String::new(),
                None => return Err("agent identity is missing".into()),
            },
            folder: string("folder"),
            launcher: string("launcher"),
            host_script: string("host_script"),
            authentication: string("authentication"),
            cpus: integer("cpus"),
            memory_mb: integer("memory_mb"),
            kfence_sample_interval_ms: integer("kfence_sample_interval_ms"),
            vmcore,
            vmcore_directory: string("vmcore_directory"),
            vmcore_memory_mb: integer("vmcore_memory_mb"),
            rootfs_overlay: string("rootfs_overlay"),
            nested_docker: table
                .get("nested_docker")
                .and_then(Item::as_bool)
                .unwrap_or(false),
            user_default_args: strings("user_default_args")?,
            mounts: strings("mounts")?,
            disks: strings("disks")?,
            dangerously_allow_unowned: table
                .get("dangerously_allow_unowned")
                .and_then(Item::as_bool)
                .unwrap_or(false),
            lifecycle: table
                .get("lifecycle")
                .map(|item| {
                    let mut document = DocumentMut::new();
                    document["lifecycle"] = item.clone();
                    let authored =
                        crate::policy::parse_toml_with_timestamps(&document.to_string())?.0;
                    crate::host_lifecycle::scheduled::configuration(&authored["lifecycle"])
                })
                .transpose()?,
        };
        agent.validate_configuration()?;
        Ok(agent)
    }
}

/// Project roles have logical names. Durable identity is assigned by adoption,
/// while their authored launcher/resource fields use the ordinary validator.
pub(crate) fn check_project(source: &str) -> Result<(), Error> {
    let document: DocumentMut = source.parse()?;
    if let Some(agents) = document.get("agents") {
        for (name, item) in agents
            .as_table_like()
            .ok_or("agents must be a table")?
            .iter()
        {
            if !crate::host_platform::valid_agent_name(name) {
                return Err("invalid logical agent name".into());
            }
            Agent::definition(name.into(), item, false)?;
        }
    }
    Ok(())
}

pub fn policy_path() -> Result<PathBuf, Error> {
    let path = crate::host_platform::config_path();
    if path.is_file() {
        return crate::native_config::read(&path)?
            .policy_file
            .ok_or_else(|| "policy_file is missing".into());
    }
    Ok(crate::host_platform::config_dir().join("policy.toml"))
}

pub fn read_document(path: &Path) -> Result<DocumentMut, Error> {
    let source = match std::fs::read_to_string(path) {
        Ok(source) => source,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(DocumentMut::new()),
        Err(error) => return Err(error.into()),
    };
    Ok(DocumentMut::from_str(&source)?)
}

pub fn save_document(path: &Path, document: &DocumentMut) -> Result<(), Error> {
    let parent = path.parent().ok_or("policy file has no parent")?;
    std::fs::create_dir_all(parent)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(document.to_string().as_bytes())?;
    temporary.flush()?;
    temporary.as_file().sync_all()?;
    temporary.persist(path)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub fn validate_document(
    path: &Path,
    document: &DocumentMut,
) -> Result<crate::policy::Policy, Error> {
    let mut temporary =
        tempfile::NamedTempFile::new_in(path.parent().ok_or("policy has no parent")?)?;
    temporary.write_all(document.to_string().as_bytes())?;
    Ok(crate::policy::Policy::from_native_path(temporary.path())?)
}

/// Read configured host agents from the atomic native policy snapshot.
/// Policy-only overrides do not create host agents. Fresh creation owns ID
/// assignment; status does not migrate or rewrite configuration.
pub fn list() -> Result<Vec<Agent>, Error> {
    list_from(&policy_path()?)
}

pub fn list_from(path: &Path) -> Result<Vec<Agent>, Error> {
    let document = read_document(path)?;
    let mut agents = Vec::new();
    if let Some(table) = document.get("agents").and_then(Item::as_table_like) {
        for (name, item) in table.iter() {
            let fields = item
                .as_table_like()
                .ok_or_else(|| format!("agent {name}: metadata must be a TOML table"))?;
            let host_settings = CONFIGURATION_FIELDS
                .iter()
                .any(|key| fields.contains_key(key));
            // Retained incarnation evidence also identifies a host record if
            // its configuration was damaged. Do not hide it as a policy entry.
            if !host_settings
                && !crate::host_runs::path(name).try_exists()?
                && !crate::host_platform::config_dir()
                    .join("agents")
                    .join(name)
                    .join("config-share/host-launch-context.json")
                    .try_exists()?
            {
                continue;
            }
            agents.push(
                Agent::from_item(name.into(), item)
                    .map_err(|error| format!("agent {name}: {error}"))?,
            );
        }
    }
    agents.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(agents)
}

/// An operation must not choose between names sharing a durable identity.
pub fn by_id<'a>(agents: &'a [Agent], id: &str) -> Result<Option<&'a Agent>, Error> {
    let mut matching = agents.iter().filter(|agent| agent.id == id);
    let selected = matching.next();
    if let (Some(selected), Some(other)) = (selected, matching.next()) {
        return Err(format!(
            "agent {}: durable identity {id} is also configured for agent {}",
            selected.name, other.name
        )
        .into());
    }
    Ok(selected)
}

/// Reread configuration without replacing a previously selected name or ID.
pub fn refresh(selected: &Agent) -> Result<Agent, Error> {
    refresh_from(&list()?, selected)
}

pub fn refresh_from(agents: &[Agent], selected: &Agent) -> Result<Agent, Error> {
    by_id(agents, &selected.id)?
        .filter(|current| current.name == selected.name)
        .cloned()
        .ok_or_else(|| {
            format!(
                "agent {}: configuration identity changed or was removed",
                selected.name
            )
            .into()
        })
}

/// Preserve the assigned 10.200/16 identity and avoid addresses already in
/// the derived live attachment projection.
pub fn reserve_network_slot(name: &str) -> Result<u16, Error> {
    let path = policy_path()?;
    let _lock = crate::approvals::lock_policy(&path)?;
    let mut document = read_document(&path)?;
    let agents = document
        .get("agents")
        .and_then(Item::as_table_like)
        .ok_or("Agent not found")?;
    if !agents.contains_key(name) {
        return Err("Agent not found".into());
    }
    let mut used = std::collections::HashMap::<u16, String>::new();
    let mut current = None;
    for (other, item) in agents.iter() {
        let Some(slot) = item.get("network_slot") else {
            continue;
        };
        let slot = slot
            .as_integer()
            .ok_or("agent network slot must be an integer")?;
        let slot = u16::try_from(slot).map_err(|_| "agent network slot is outside 0-65534")?;
        if slot == u16::MAX {
            return Err("agent network slot is outside 0-65534".into());
        }
        if let Some(previous) = used.insert(slot, other.to_owned()) {
            return Err(format!(
                "network slot {slot} is already assigned to both {previous} and {other}"
            )
            .into());
        }
        if other == name {
            current = Some(slot);
        }
    }
    let mut active = std::collections::HashMap::new();
    let configured = crate::native_config::read(&crate::host_platform::config_path())?;
    for other in list()? {
        // A damaged run cannot replace the retained host listener source.
        // Persistent policy slots still reserve addresses for these agents.
        let run = crate::host_runs::read(&other.name).ok().flatten();
        if run.as_ref().is_some_and(|run| run["state"] == "stopped") {
            continue;
        }
        let saved_ip = run
            .as_ref()
            .filter(|run| {
                run["agent_id"] == other.id
                    && crate::host_runs::id(&other.name).ok().as_deref()
                        == run["run_id"]
                            .as_str()
                            .map(|id| format!("safeyolo-{id}"))
                            .as_deref()
            })
            .and_then(|run| run["ip"].as_str());
        let listener_ip = configured
            .listeners
            .iter()
            .find(|listener| {
                listener.agent_id == other.name
                    && crate::host_platform::is_managed_agent_listener(listener)
            })
            .and_then(|listener| listener.source_id());
        let Some(ip) = saved_ip.or(listener_ip.as_deref()) else {
            continue;
        };
        let Ok([10, 200, third, fourth]) = ip.parse::<std::net::Ipv4Addr>().map(|ip| ip.octets())
        else {
            continue;
        };
        let address = u16::from(third) * 256 + u16::from(fourth);
        if address > 0 {
            active.insert(other.name, address - 1);
        }
    }
    for (other, slot) in active.iter() {
        if other != name {
            if let Some(owner) = used.get(slot) {
                if owner != other {
                    return Err(format!(
                        "network slot {slot} is assigned to {owner} and used by live agent {other}"
                    )
                    .into());
                }
            } else {
                used.insert(*slot, other.clone());
            }
        }
    }
    if let Some(slot) = current {
        if used.get(&slot).is_some_and(|owner| owner != name) {
            return Err("agent network slot conflicts with a live agent".into());
        }
        return Ok(slot);
    }
    let own_active = active.get(name).copied();
    let slot = own_active
        .filter(|slot| !used.contains_key(slot))
        .or_else(|| (0..u16::MAX).find(|slot| !used.contains_key(slot)))
        .ok_or("no free SafeYolo agent network slots")?;
    document["agents"][name]["network_slot"] = value(i64::from(slot));
    save_document(&path, &document)?;
    Ok(slot)
}

/// Reserve a unique Tailnet HTTPS port, returning its previous value so a
/// failed presentation can restore the host-owned policy.
pub fn reserve_tailnet_port(name: &str) -> Result<(u16, Option<u16>), Error> {
    let path = policy_path()?;
    let _lock = crate::approvals::lock_policy(&path)?;
    let mut document = read_document(&path)?;
    let agents = document
        .get("agents")
        .and_then(Item::as_table_like)
        .ok_or("Agent not found")?;
    let mut used = std::collections::HashSet::new();
    let mut previous = None;
    let mut found = false;
    for (other, item) in agents.iter() {
        if other == name {
            found = true;
            previous = item.get("tailnet_port").and_then(Item::as_integer);
        } else if let Some(port) = item.get("tailnet_port").and_then(Item::as_integer) {
            used.insert(port);
        }
    }
    if !found {
        return Err("Agent not found".into());
    }
    let prior = previous.map(u16::try_from).transpose()?;
    let port = if let Some(port) = prior {
        if port == 0 || used.contains(&i64::from(port)) {
            return Err(
                format!("tailnet HTTPS port {port} is already assigned to another agent").into(),
            );
        }
        port
    } else {
        let port = (8443..=8999)
            .find(|port| !used.contains(&i64::from(*port)))
            .ok_or("no free automatic tailnet ports in 8443-8999")?;
        document["agents"][name]["tailnet_port"] = value(i64::from(port));
        save_document(&path, &document)?;
        port
    };
    Ok((port, prior))
}

pub fn restore_tailnet_port(
    name: &str,
    expected: u16,
    previous: Option<u16>,
) -> Result<bool, Error> {
    let path = policy_path()?;
    let _lock = crate::approvals::lock_policy(&path)?;
    let mut document = read_document(&path)?;
    let Some(agents) = document.get("agents").and_then(Item::as_table_like) else {
        return Ok(false);
    };
    let Some(item) = agents.get(name) else {
        return Ok(false);
    };
    if item.get("tailnet_port").and_then(Item::as_integer) != Some(i64::from(expected)) {
        return Ok(false);
    }
    match previous {
        Some(port) => document["agents"][name]["tailnet_port"] = value(i64::from(port)),
        None => {
            document["agents"][name]
                .as_table_like_mut()
                .ok_or("agent metadata must be a table")?
                .remove("tailnet_port");
        }
    }
    save_document(&path, &document)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_and_saved_metadata_use_the_same_configuration_constraints() {
        for setting in [
            "",
            "cpus=8",
            "cpus=0",
            "cpus='8'",
            "cpus=2026-01-01",
            "memory_mb=512",
            "memory_mb=0",
            "memory_mb='512'",
            "kfence_sample_interval_ms=0",
            "kfence_sample_interval_ms=-1",
            "authentication='host-vault'",
            "authentication='invalid'",
            "vmcore=true\nvmcore_directory='/private'\nvmcore_memory_mb=256\nmemory_mb=1024",
            "vmcore=true",
            "vmcore_memory_mb=0",
            "vmcore=true\nvmcore_directory='/private'\nvmcore_memory_mb=1024\nmemory_mb=1024",
            "nested_docker=true",
            "nested_docker=1",
            "mounts=['/owned:/work:rw']",
            "mounts=[false]",
            "disks=['/build-storage:128G']",
            "disks=['/build-storage:32M']",
            "disks=['/build-storage:128X']",
            "disks=['/workspace:128G']",
            "disks=['/build-storage:128G', '/build-storage:64G']",
            "mounts=['/owned:/build-storage']\ndisks=['/build-storage:128G']",
            "mounts=['/owned:/data/sub:ro']\ndisks=['/data:128G']",
            "disks=['/data:128G', '/data/sub:64G']",
            "disks=[false]",
            "disks=[2026-01-01]",
            "folder='2026-01-01'",
            "folder=2026-01-01",
            "launcher=2026-01-01T00:00:00Z",
            "host_script=2026-01-01",
            "rootfs_overlay=2026-01-01",
            "vmcore_directory=2026-01-01",
            "mounts=[2026-01-01]",
            "user_default_args=[2026-01-01]",
            "user_default_args=['--model', 'owned']",
            "lifecycle={mode='on_demand'}",
            "lifecycle={mode='invalid'}",
            "lifecycle={mode='on_demand',stop_by=2099-01-01T00:00:00Z}",
        ] {
            let source = format!("[agents.alice]\nagent_id='ag-alice'\n{setting}\n");
            let document: DocumentMut = source.parse().unwrap();
            let saved = Agent::from_item("alice".into(), &document["agents"]["alice"]);
            let active = (|| -> Result<Agent, Error> {
                let policy = crate::policy::Policy::native_source(
                    &source,
                    Path::new("/owned/policy.toml"),
                    None,
                    0.,
                )?;
                policy
                    .agent_metadata("alice")?
                    .ok_or_else(|| "active metadata missing".into())
            })();
            assert_eq!(saved.is_ok(), active.is_ok(), "{setting}");
            if let (Ok(saved), Ok(active)) = (saved, active) {
                assert_eq!(
                    serde_json::to_value(saved).unwrap(),
                    serde_json::to_value(active).unwrap(),
                    "{setting}"
                );
            }
        }
    }

    #[test]
    fn agent_disks_reject_invalid_specs_and_overlapping_destinations() {
        let valid = DocumentMut::from_str(
            "[agents.alice]\nagent_id='ag-alice'\nmounts=['/owned:/ref:ro']\ndisks=['/build-storage:128G', '/cache:64M']\n",
        )
        .unwrap();
        let agent = Agent::from_item("alice".into(), &valid["agents"]["alice"]).unwrap();
        assert_eq!(agent.disks, vec!["/build-storage:128G", "/cache:64M"]);

        for invalid in [
            "disks=['/build-storage:32M']",
            "disks=['/build-storage:128X']",
            "disks=['/workspace:128G']",
            "disks=[\"/build-storage\\n/evil:128G\"]",
            "disks=['/build-storage:128G', '/build-storage:64G']",
            "disks=['/data:128G', '/data/sub:64G']",
            "mounts=['/owned:/build-storage']\ndisks=['/build-storage:128G']",
            "mounts=['/owned:/data/sub:ro']\ndisks=['/data:128G']",
            "mounts=['/owned:/data']\ndisks=['/data/sub:64G']",
        ] {
            let source = format!("[agents.alice]\nagent_id='ag-alice'\n{invalid}\n");
            let document = DocumentMut::from_str(&source).unwrap();
            assert!(
                Agent::from_item("alice".into(), &document["agents"]["alice"]).is_err(),
                "expected error for: {invalid}"
            );
        }
    }

    #[test]
    fn nested_docker_is_an_explicit_boolean_operator_setting() {
        for (setting, enabled) in [
            ("", false),
            ("nested_docker = false", false),
            ("nested_docker = true", true),
        ] {
            let document = DocumentMut::from_str(&format!(
                "[agents.alice]\nagent_id = 'ag-alice'\n{setting}\n"
            ))
            .unwrap();
            let agent = Agent::from_item("alice".into(), &document["agents"]["alice"]).unwrap();
            assert_eq!(agent.nested_docker, enabled);
        }
        for setting in ["'true'", "1", "[]"] {
            let document = DocumentMut::from_str(&format!(
                "[agents.alice]\nagent_id = 'ag-alice'\nnested_docker = {setting}\n"
            ))
            .unwrap();
            let error = Agent::from_item("alice".into(), &document["agents"]["alice"])
                .err()
                .unwrap();
            assert_eq!(error.to_string(), "nested_docker must be a Boolean");
        }
    }

    #[test]
    fn kfence_selection_accepts_zero_and_rejects_invalid_authored_values() {
        for (authored, interval) in [
            ("", None),
            ("kfence_sample_interval_ms=0", Some(0)),
            ("kfence_sample_interval_ms=100", Some(100)),
        ] {
            let document =
                DocumentMut::from_str(&format!("[agents.work]\nagent_id='ag-work'\n{authored}\n"))
                    .unwrap();
            let agent = Agent::from_item("work".into(), &document["agents"]["work"]).unwrap();
            assert_eq!(agent.kfence_sample_interval_ms, interval);
        }
        for authored in ["-1", "'100'", "true", "[]"] {
            let document = DocumentMut::from_str(&format!(
                "[agents.work]\nagent_id='ag-work'\nkfence_sample_interval_ms={authored}\n"
            ))
            .unwrap();
            assert!(Agent::from_item("work".into(), &document["agents"]["work"]).is_err());
        }
    }

    #[test]
    fn policy_overrides_are_read_only_and_separate_from_host_agents() {
        let root = tempfile::tempdir().unwrap();
        let policy = root.path().join("policy.toml");
        let source = "[agents]\nbob={egress='deny'}\n[agents.alice.hosts]\n'*'={egress='allow'}\n[agents.configured]\nagent_id='ag-original'\nmemory_mb=512\n";
        std::fs::write(&policy, source).unwrap();
        crate::host_platform::with_config(root.path().join("config.toml"), || {
            let agents = list().unwrap();
            assert_eq!(agents.len(), 1);
            assert_eq!(agents[0].name, "configured");
            assert_eq!(agents[0].id, "ag-original");
            assert_eq!(agents[0].memory_mb, Some(512));
        });
        assert_eq!(std::fs::read_to_string(policy).unwrap(), source);
    }

    #[test]
    fn damaged_host_identity_is_not_hidden_by_policy_only_fields() {
        let root = tempfile::tempdir().unwrap();
        let policy = root.path().join("policy.toml");
        crate::host_platform::with_config(root.path().join("config.toml"), || {
            for source in [
                "[agents.alice]\negress='allow'\nmemory_mb=512\n",
                "[agents.alice]\negress='allow'\nagent_id=7\n",
            ] {
                std::fs::write(&policy, source).unwrap();
                let error = list().err().unwrap().to_string();
                assert!(error.contains("agent alice:"), "{error}");
                assert!(
                    error.contains("identity") || error.contains("agent_id"),
                    "{error}"
                );
                assert_eq!(std::fs::read_to_string(&policy).unwrap(), source);
            }
            let source = "[agents.alice]\negress='allow'\n";
            std::fs::write(&policy, source).unwrap();
            for record in [
                crate::host_runs::path("alice"),
                root.path()
                    .join("agents/alice/config-share/host-launch-context.json"),
            ] {
                std::fs::create_dir_all(record.parent().unwrap()).unwrap();
                std::fs::write(&record, "corrupt").unwrap();
                let error = list().err().unwrap().to_string();
                assert!(
                    error.contains("agent alice: agent identity is missing"),
                    "{error}"
                );
                assert_eq!(std::fs::read_to_string(&policy).unwrap(), source);
                assert_eq!(std::fs::read_to_string(&record).unwrap(), "corrupt");
                std::fs::remove_file(record).unwrap();
            }
            assert!(list().unwrap().is_empty());
        });
    }

    #[test]
    fn agent_cpus_must_be_positive_integer() {
        for (authored, expected) in [("", None), ("cpus=1", Some(1)), ("cpus=8", Some(8))] {
            let document =
                DocumentMut::from_str(&format!("[agents.work]\nagent_id='ag-work'\n{authored}\n"))
                    .unwrap();
            let agent = Agent::from_item("work".into(), &document["agents"]["work"]).unwrap();
            assert_eq!(agent.cpus, expected);
        }
        for authored in ["0", "-1", "'8'", "true", "[]"] {
            let document = DocumentMut::from_str(&format!(
                "[agents.work]\nagent_id='ag-work'\ncpus={authored}\n"
            ))
            .unwrap();
            assert!(Agent::from_item("work".into(), &document["agents"]["work"]).is_err());
        }
    }
}
