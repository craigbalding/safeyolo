//! Configured agents in the host-owned policy.toml.

use std::{
    fs::File,
    io::Write,
    path::{Path, PathBuf},
    str::FromStr,
};

use serde_json::{Value, json};
use toml_edit::{DocumentMut, Item, value};

use crate::Error;

pub(crate) const DEFAULT_CPUS: i64 = 4;

pub(crate) const CONFIGURATION_FIELDS: &[&str] = &[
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
    pub(crate) launcher: Option<String>,
    pub(crate) host_script: Option<String>,
    pub(crate) authentication: Option<String>,
    pub(crate) cpus: Option<i64>,
    pub(crate) memory_mb: Option<i64>,
    pub(crate) kfence_sample_interval_ms: Option<i64>,
    #[serde(default)]
    pub(crate) vmcore: bool,
    pub(crate) vmcore_directory: Option<String>,
    pub(crate) vmcore_memory_mb: Option<i64>,
    pub(crate) rootfs_overlay: Option<String>,
    #[serde(default)]
    pub(crate) nested_docker: bool,
    #[serde(default)]
    pub(crate) user_default_args: Vec<String>,
    #[serde(default)]
    pub(crate) mounts: Vec<String>,
    #[serde(default)]
    pub(crate) disks: Vec<String>,
    #[serde(default)]
    pub(crate) dangerously_allow_unowned: bool,
    pub(crate) lifecycle: Option<crate::host_lifecycle::scheduled::Configuration>,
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
    pub(crate) fn from_active(name: &str, fields: &Value) -> Result<Self, Error> {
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
            && self
                .vmcore_memory_mb
                .unwrap_or(crate::kernel_vmcore::DEFAULT_MEMORY_MB)
                >= self.memory_mb.unwrap_or(4096)
        {
            return Err("capture memory must be smaller than the VM's total memory".into());
        }
        crate::host_boot::validate_disks_and_mounts(&self.disks, &self.mounts)?;
        Ok(())
    }

    fn from_item(name: String, item: &Item) -> Result<Self, Error> {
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

pub(crate) fn policy_path() -> Result<PathBuf, Error> {
    let path = crate::host_platform::config_path();
    if path.is_file() {
        return crate::native_config::read(&path)?
            .policy_file
            .ok_or_else(|| "policy_file is missing".into());
    }
    Ok(crate::host_platform::config_dir().join("policy.toml"))
}

fn read_document(path: &Path) -> Result<DocumentMut, Error> {
    let source = match std::fs::read_to_string(path) {
        Ok(source) => source,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(DocumentMut::new()),
        Err(error) => return Err(error.into()),
    };
    Ok(DocumentMut::from_str(&source)?)
}

fn save_document(path: &Path, document: &DocumentMut) -> Result<(), Error> {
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

fn validate_document(path: &Path, document: &DocumentMut) -> Result<crate::policy::Policy, Error> {
    let mut temporary =
        tempfile::NamedTempFile::new_in(path.parent().ok_or("policy has no parent")?)?;
    temporary.write_all(document.to_string().as_bytes())?;
    Ok(crate::policy::Policy::from_native_path(temporary.path())?)
}

/// Add and update both express desired saved intent at one guest destination.
fn edit_mounts(item: &mut Item, destination: &str, desired: Option<&str>) -> Result<(), Error> {
    let mut mounts = match item.get("mounts") {
        Some(value) => value
            .as_array()
            .ok_or("agent mounts must be an array")?
            .clone(),
        None => toml_edit::Array::new(),
    };
    let mut selected = Vec::new();
    for (index, entry) in mounts.iter().enumerate() {
        if crate::host_boot::mount_destination(
            entry.as_str().ok_or("agent mounts must contain strings")?,
        )? == destination
        {
            selected.push(index);
        }
    }
    if let Some(desired) = desired {
        if let Some(first) = selected.first().copied() {
            mounts.replace(first, desired);
            for index in selected.into_iter().skip(1).rev() {
                mounts.remove(index);
            }
        } else {
            mounts.push(desired);
        }
    } else {
        for index in selected.into_iter().rev() {
            mounts.remove(index);
        }
    }
    item["mounts"] = value(mounts);
    Ok(())
}

fn edit_disks(item: &mut Item, destination: &str, desired: Option<&str>) -> Result<(), Error> {
    let mut disks = match item.get("disks") {
        Some(value) => value
            .as_array()
            .ok_or("agent disks must be an array")?
            .clone(),
        None => toml_edit::Array::new(),
    };
    let mut selected = Vec::new();
    for (index, entry) in disks.iter().enumerate() {
        if crate::host_boot::disk_destination(
            entry.as_str().ok_or("agent disks must contain strings")?,
        )? == destination
        {
            selected.push(index);
        }
    }
    if let Some(desired) = desired {
        if let Some(first) = selected.first().copied() {
            disks.replace(first, desired);
            for index in selected.into_iter().skip(1).rev() {
                disks.remove(index);
            }
        } else {
            disks.push(desired);
        }
    } else {
        for index in selected.into_iter().rev() {
            disks.remove(index);
        }
    }
    item["disks"] = value(disks);
    Ok(())
}

pub(crate) async fn saved_mount(
    selected: &Agent,
    operation: &str,
    operand: &str,
) -> Result<Value, Error> {
    let directory = crate::host_platform::config_dir()
        .join("agents")
        .join(&selected.name);
    let _setup = tokio::task::spawn_blocking(move || {
        crate::host_lifecycle::SetupLock::acquire_in(&directory, None)
    })
    .await??;
    let path = policy_path()?;
    let lock_path = path.clone();
    let _policy =
        tokio::task::spawn_blocking(move || crate::approvals::lock_policy(&lock_path)).await??;
    let agent = refresh(selected)?;
    let (destination, desired) = match operation {
        "add" | "update" => {
            let (_, destination, _) = crate::host_boot::mount(operand)?;
            (destination, Some(operand))
        }
        "remove" => (crate::host_boot::guest_mount_destination(operand)?, None),
        _ => return Err(crate::cli_spec::usage::AGENT_MOUNTS.into()),
    };
    let mut document = read_document(&path)?;
    let before = document.to_string();
    edit_mounts(&mut document["agents"][&agent.name], &destination, desired)?;
    let saved = Agent::from_item(agent.name.clone(), &document["agents"][&agent.name])?;
    crate::host_boot::validate(&saved)?;
    validate_document(&path, &document)?;
    let changed = before != document.to_string();
    if changed {
        save_document(&path, &document)?;
    }
    let observed = crate::host_lifecycle::runtime(&saved).await?;
    Ok(
        json!({"ok":true,"operation":operation,"root":crate::host_platform::config_dir(),
        "agent":saved.name,"agent_id":saved.id,"destination":destination,
        "saved_configuration_changed":changed,"saved_mounts":saved.mounts,
        "live_mounts":observed["live_mounts"],"runtime_state":observed["runtime_state"],
        "effective_configuration":observed["effective_configuration"],
        "next_start_configuration":observed["next_start_configuration"],
        "scope":"saved configuration only; the current sandbox is unchanged. The next explicit start uses saved mounts."}),
    )
}

/// Keep saved path references stable through publication and optional home deletion.
pub(crate) struct RemovalPolicy {
    path: PathBuf,
    _lock: File,
}

impl RemovalPolicy {
    pub(crate) async fn acquire() -> Result<Self, Error> {
        let path = policy_path()?;
        let lock_path = path.clone();
        let lock = tokio::task::spawn_blocking(move || crate::approvals::lock_policy(&lock_path))
            .await??;
        Ok(Self { path, _lock: lock })
    }

    pub(crate) fn agents(&self) -> Result<Vec<Agent>, Error> {
        list_from(&self.path)
    }

    /// Rename the saved definition and its identity-bound policy references.
    /// The caller holds the stopped agent's setup lock and moves its state.
    pub(crate) fn rename_definition(
        &self,
        selected: &Agent,
        name: &str,
        apply: bool,
    ) -> Result<Agent, Error> {
        refresh_from(&self.agents()?, selected)?;
        let mut document = read_document(&self.path)?;
        let original = validate_document(&self.path, &document)?;
        let agents = document["agents"]
            .as_table_like_mut()
            .ok_or("agents table is missing")?;
        if agents.contains_key(name) {
            return Err(
                format!("agent name {name} is already configured; choose an unused name").into(),
            );
        }
        let definition = agents.remove(&selected.name).ok_or("agent not found")?;
        agents.insert(name, definition);
        rename_policy_references(&mut document, &original, selected, name, &self.path)?;
        let agent = Agent::from_item(name.into(), &document["agents"][name])?;
        validate_document(&self.path, &document)?;
        if apply {
            save_document(&self.path, &document)?;
        }
        Ok(agent)
    }

    /// The caller also holds the selected agent's setup lock.
    pub(crate) fn remove_definition(&self, selected: &Agent, apply: bool) -> Result<(), Error> {
        refresh_from(&self.agents()?, selected)?;
        let mut document = read_document(&self.path)?;
        document["agents"]
            .as_table_like_mut()
            .ok_or("agents table is missing")?
            .remove(&selected.name);
        validate_document(&self.path, &document).map_err(|error| format!("cannot remove agent {}: {error}. Resolve the reported policy error through its configuration owner before retrying removal; use configure approvals for named approval dependencies", selected.name))?;
        if apply {
            save_document(&self.path, &document)?;
        }
        Ok(())
    }
}

/// A host-owned rename changes names and paths, never grant scopes or lifetimes.
fn rename_policy_references(
    document: &mut DocumentMut,
    original: &crate::policy::Policy,
    selected: &Agent,
    name: &str,
    path: &Path,
) -> Result<(), Error> {
    let matches = |current: &str, id: &str| current == selected.name && id == selected.id;
    for (key, mut grant) in original.support_grants() {
        let before = grant.revision();
        if grant.support_instance_id.is_none()
            && matches(&grant.support.name, &grant.support.agent_id)
        {
            grant.support.name = name.into();
        }
        for target in &mut grant.targets {
            if matches(&target.name, &target.agent_id) {
                target.name = name.into();
            }
        }
        if grant.revision() != before {
            grant.acknowledgment = Some(grant.revision());
            document["support_grants"][&key] = value(serde_json::to_string(&grant)?);
        }
    }
    let mut delegation_revisions = std::collections::BTreeMap::new();
    for (key, original) in original.delegations() {
        let mut grant = original.clone();
        for reviewer in &mut grant.reviewers {
            if reviewer.instance_id.is_none() && matches(&reviewer.name, &reviewer.agent_id) {
                reviewer.name = name.into();
            }
        }
        for beneficiary in &mut grant.beneficiaries {
            if matches(&beneficiary.name, &beneficiary.agent_id) {
                beneficiary.name = name.into();
            }
        }
        for scope in &mut grant.scopes {
            if let crate::policy::delegation::Scope::DesktopPresent { run, .. } = scope
                && matches(&run.agent, &run.agent_id)
            {
                run.agent = name.into();
            }
        }
        if grant.revision() != original.revision() {
            grant.acknowledgment = Some(grant.revision());
            document["approval_delegations"][key] = value(serde_json::to_string(&grant)?);
        }
        delegation_revisions.insert(key, grant.revision());
    }
    let root = crate::host_platform::config_dir().join("agents");
    let old_path = root.join(&selected.name).to_string_lossy().into_owned();
    let new_path = root.join(name).to_string_lossy().into_owned();
    let relocate = |text: &str| {
        text.strip_prefix(&old_path)
            .filter(|tail| tail.is_empty() || tail.starts_with('/') || tail.starts_with(':'))
            .map(|tail| format!("{new_path}{tail}"))
    };
    for (_, agent) in document["agents"]
        .as_table_like_mut()
        .ok_or("agents table is missing")?
        .iter_mut()
    {
        for field in [
            "folder",
            "host_script",
            "rootfs_overlay",
            "vmcore_directory",
        ] {
            if let Some(replacement) = agent.get(field).and_then(Item::as_str).and_then(&relocate) {
                agent[field] = value(replacement);
            }
        }
        for field in ["mounts", "user_default_args"] {
            if agent.get(field).is_none() {
                continue;
            }
            if let Some(values) = agent[field].as_array_mut() {
                for item in values.iter_mut() {
                    if let Some(replacement) = item.as_str().and_then(&relocate) {
                        *item = toml_edit::Value::from(replacement);
                    }
                }
            }
        }
    }
    let mut issued = Vec::new();
    for agent in list_from(path)? {
        let new_name = if agent.id == selected.id {
            name
        } else {
            &agent.name
        };
        for kind in [
            "network_grants",
            "credential_grants",
            "service_grants",
            "binding_grants",
            "coord_grants",
            "desktop_grants",
        ] {
            for mut grant in original.issued_access(&agent.name, kind) {
                let was_current = grant.source_applicable(original);
                if grant.reviewer.instance_id.is_none()
                    && matches(&grant.reviewer.name, &grant.reviewer.agent_id)
                {
                    grant.reviewer.name = name.into();
                }
                if matches(&grant.beneficiary.agent, &grant.beneficiary.agent_id) {
                    grant.beneficiary.agent = name.into();
                }
                if grant.action["agent_id"] == selected.id && grant.action["agent"] == selected.name
                {
                    grant.action["agent"] = json!(name);
                }
                if grant.action["run"]["agent_id"] == selected.id
                    && grant.action["run"]["agent"] == selected.name
                {
                    grant.action["run"]["agent"] = json!(name);
                }
                if was_current && let Some(revision) = delegation_revisions.get(&grant.delegation) {
                    grant.delegation_revision = revision.clone();
                }
                // Move identity-bound records before validating their new table owner.
                document["agents"][new_name][kind][&grant.approval_id] =
                    value(serde_json::to_string(&grant)?);
                issued.push((new_name.to_owned(), kind, was_current, grant));
            }
        }
    }
    let current = validate_document(path, document)?;
    for (new_name, kind, was_current, mut grant) in issued {
        if was_current {
            grant.policy_revision = crate::approvals::pending::revision(&current, &grant.action)
                .ok_or("renamed grant policy revision is unavailable")?;
        } else if grant.source_applicable(&current) {
            // Renaming back must not revive an older, invalidated source binding.
            grant.policy_revision = crate::approvals::pending::digest(&json!({
                "inactive_before_rename":grant.policy_revision,"agent_id":selected.id,
                "previous_name":selected.name,"name":name
            }));
        }
        document["agents"][&new_name][kind][&grant.approval_id] =
            value(serde_json::to_string(&grant)?);
    }
    Ok(())
}

/// Inventory only the local owners already available to this host command.
pub(crate) fn retained_references(agent: &Agent) -> Value {
    let policy = (|| -> Result<Value, Error> {
        let policy = crate::policy::Policy::from_native_path(&policy_path()?)?;
        let support = policy
            .support_grants()
            .into_iter()
            .filter_map(|(name, grant)| {
                ((grant.support_instance_id.is_none() && grant.support.agent_id == agent.id)
                    || grant
                        .targets
                        .iter()
                        .any(|target| target.agent_id == agent.id))
                .then_some(name)
            })
            .collect::<Vec<_>>();
        let delegations = policy
            .delegations()
            .iter()
            .filter_map(|(name, delegation)| {
                (delegation
                    .reviewers
                    .iter()
                    .filter_map(|reviewer| reviewer.local_agent())
                    .chain(delegation.beneficiaries.iter().cloned())
                    .any(|entry| entry.agent_id == agent.id))
                .then_some(name)
            })
            .collect::<Vec<_>>();
        Ok(
            json!({"state":"observed","support_grants":support,"approval_delegations":delegations,
            "note":"Support grants remain saved and may become inactive when this identity is removed. Approval dependencies must be changed explicitly before retirement."}),
        )
    })();
    let root = crate::host_platform::config_dir();
    json!({"policy":reference_result(policy),
        "factories":reference_result(crate::factory::agent_references(&root, &agent.name)),
        "coord":reference_result(crate::coord_rooms::agent_references(&root, &agent.id)),
        "credentials":{"state":"unknown","reason":"Credential metadata is not open in this local command. Retirement does not create or unlock storage. Inspect credential bindings through the existing credentials owner."},
        "scope":"Local owner observations at preview time; remote references are unknown. These records are retained, not revoked or reassigned by retirement."})
}

fn reference_result(result: Result<Value, Error>) -> Value {
    result.unwrap_or_else(|error| json!({"state":"unknown","error":error.to_string()}))
}

/// Local operator configuration only. Executables and arguments are never
/// accepted by the remote lifecycle API.
pub async fn configure(
    name: &str,
    options: &[(String, String)],
    create: bool,
    factory: Option<(&Path, &str, bool)>,
) -> Result<Agent, Error> {
    configure_with_host_state(name, options, create, factory, None).await
}

/// Prepare the saved selection without changing authority or repeating a
/// completed host setup. The ordinary setup lock also serializes start.
pub(crate) async fn prepare_saved(agent: &Agent) -> Result<serde_json::Value, Error> {
    let directory = crate::host_platform::config_dir()
        .join("agents")
        .join(&agent.name);
    let _setup = crate::host_lifecycle::SetupLock::acquire_in_async(&directory).await?;
    let current = refresh(agent)?;
    crate::host_boot::validate(&current)?;
    let command = directory.join("home/.safeyolo-command");
    let receipt = crate::guest_commands::read_state(&directory.join("host-setup.json"))?;
    let identity = current
        .host_script
        .as_ref()
        .map(|_| crate::host_boot::setup_identity(&current))
        .transpose()?;
    if command.is_file() && (identity.is_none() || receipt.as_ref() == identity.as_ref()) {
        return Ok(
            serde_json::json!({"state":"prepared","reused":true,"source":"existing agent setup"}),
        );
    }
    let runtime = crate::host_lifecycle::runtime(&current).await?;
    if runtime["runtime_state"] != "stopped" {
        // Existing agents can predate setup receipts. Keep a working staged
        // command, while disclosing that its original setup source is unknown.
        if command.is_file() && receipt.is_none() {
            return Ok(
                serde_json::json!({"state":"prepared","reused":true,"source":"existing command; original host setup receipt unavailable"}),
            );
        }
        return Err(format!("agent {} has pending setup; inspect agent diagnostics and stop this agent before staging changed host setup", current.name).into());
    }
    if identity.is_none() {
        return Err(format!("agent {} has no staged command or saved host setup script; use agent configure {} --host-script PATH", current.name,current.name).into());
    }
    crate::host_boot::setup(&current, None, Some(false)).await?;
    if !command.is_file() {
        return Err(
            "host setup completed without a staged command; inspect the selected setup script"
                .into(),
        );
    }
    Ok(serde_json::json!({"state":"prepared","reused":false,"source":"saved agent host setup"}))
}

/// The first-launch host prompt supplies a scoped choice. Existing explicit
/// host-script callers keep their current staging behavior.
pub(crate) async fn configure_with_host_state(
    name: &str,
    options: &[(String, String)],
    create: bool,
    factory: Option<(&Path, &str, bool)>,
    copy_host_state: Option<bool>,
) -> Result<Agent, Error> {
    if !crate::host_platform::valid_agent_name(name) {
        return Err("invalid agent name".into());
    }
    let directory = crate::host_platform::config_dir().join("agents").join(name);
    let _setup = tokio::task::spawn_blocking(move || {
        crate::host_lifecycle::SetupLock::acquire_in(&directory, None)
    })
    .await??;
    let path = policy_path()?;
    let lock_path = path.clone();
    let _lock =
        tokio::task::spawn_blocking(move || crate::approvals::lock_policy(&lock_path)).await??;
    let mut document = read_document(&path)?;
    let exists = document
        .get("agents")
        .and_then(Item::as_table_like)
        .is_some_and(|agents| agents.contains_key(name));
    if create == exists {
        return Err(if create {
            "agent already exists"
        } else {
            "agent not found"
        }
        .into());
    }
    if !exists {
        document["agents"][name]["agent_id"] =
            value(format!("ag-{}", uuid::Uuid::new_v4().simple()));
    }
    for (key, text) in options {
        document["agents"][name][key.as_str()] = match key.as_str() {
            "folder" => value(
                crate::host_boot::workspace(
                    Path::new(text),
                    options
                        .iter()
                        .any(|(key, value)| key == "dangerously_allow_unowned" && value == "true")
                        || document["agents"][name]
                            .get("dangerously_allow_unowned")
                            .and_then(Item::as_bool)
                            == Some(true),
                )?
                .to_string_lossy()
                .as_ref(),
            ),
            "cpus" | "memory_mb" | "vmcore_memory_mb" => {
                let value_int: i64 = text.parse()?;
                if value_int <= 0 {
                    return Err(format!("agent {key} must be positive").into());
                }
                value(value_int)
            }
            "dangerously_allow_unowned" | "nested_docker" | "vmcore" => {
                value(text.parse::<bool>()?)
            }
            "vmcore_directory" => value(std::path::absolute(text)?.to_string_lossy().as_ref()),
            "kfence_sample_interval_ms" => {
                let interval: i64 = text.parse()?;
                if interval < 0 {
                    return Err("agent kfence_sample_interval_ms must be nonnegative".into());
                }
                value(interval)
            }
            "mounts" => {
                let (_, destination, _) = crate::host_boot::mount(text)?;
                edit_mounts(&mut document["agents"][name], &destination, Some(text))?;
                continue;
            }
            "remove_mount" => {
                edit_mounts(
                    &mut document["agents"][name],
                    text.trim_end_matches('/'),
                    None,
                )?;
                continue;
            }
            "clear_mounts" => {
                document["agents"][name]["mounts"] = value(toml_edit::Array::new());
                continue;
            }
            "disks" => {
                let (destination, _, _) = crate::host_boot::disk(text)?;
                edit_disks(&mut document["agents"][name], &destination, Some(text))?;
                continue;
            }
            "remove_disk" => {
                let destination = crate::host_boot::guest_mount_destination(text)?;
                edit_disks(&mut document["agents"][name], &destination, None)?;
                continue;
            }
            "clear_disks" => {
                document["agents"][name]["disks"] = value(toml_edit::Array::new());
                continue;
            }
            "user_default_args" => {
                let args: Vec<String> = serde_json::from_str(text)?;
                let mut array = toml_edit::Array::new();
                for arg in args {
                    array.push(arg);
                }
                value(array)
            }
            "launcher" if text.is_empty() => {
                document["agents"][name]
                    .as_table_like_mut()
                    .expect("validated agent table")
                    .remove("launcher");
                continue;
            }
            "host_script" => value(crate::host_harness::resolve_script(
                &crate::host_platform::config_dir(),
                text,
            )?),
            "launcher" | "rootfs_overlay" => value(text.as_str()),
            "authentication" if matches!(text.as_str(), "client" | "host-vault") => {
                value(text.as_str())
            }
            _ => return Err(format!("unsupported agent setting: {key}").into()),
        };
    }
    let agent = Agent::from_item(name.into(), &document["agents"][name])?;
    crate::host_boot::validate(&agent)?;
    // Validate the complete policy before atomic publication, so rejected
    // configuration leaves the saved document and running policy intact.
    validate_document(&path, &document)?;
    if options.iter().any(|(key, _)| key == "host_script") {
        if crate::host_runs::observe(name).await["runtime_state"] != "stopped" {
            return Err("stop the agent before applying a host setup script; saved configuration is unchanged".into());
        }
        crate::host_boot::setup(&agent, factory, copy_host_state).await?;
    }
    save_document(&path, &document)?;
    Ok(agent)
}

/// Read configured host agents from the atomic native policy snapshot.
/// Policy-only overrides do not create host agents. Fresh creation owns ID
/// assignment; status does not migrate or rewrite configuration.
pub fn list() -> Result<Vec<Agent>, Error> {
    list_from(&policy_path()?)
}

/// Keep the selected custody in the existing agent definition after its client
/// configuration has been saved. The caller retains this agent's setup lock.
pub(crate) async fn remember_authentication(
    selected: &Agent,
    mode: &str,
    _setup: &crate::host_lifecycle::SetupLock,
) -> Result<(), Error> {
    if !matches!(mode, "client" | "host-vault") {
        return Err("unknown authentication mode".into());
    }
    let path = policy_path()?;
    let lock_path = path.clone();
    let _policy =
        tokio::task::spawn_blocking(move || crate::approvals::lock_policy(&lock_path)).await??;
    let current = refresh(selected)?;
    let mut document = read_document(&path)?;
    document["agents"][&current.name]["authentication"] = value(mode);
    validate_document(&path, &document)?;
    save_document(&path, &document)
}

fn list_from(path: &Path) -> Result<Vec<Agent>, Error> {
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

fn refresh_from(agents: &[Agent], selected: &Agent) -> Result<Agent, Error> {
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
pub(crate) fn reserve_network_slot(name: &str) -> Result<u16, Error> {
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
pub(crate) fn reserve_tailnet_port(name: &str) -> Result<(u16, Option<u16>), Error> {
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

pub(crate) fn restore_tailnet_port(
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

    #[tokio::test]
    async fn saved_edits_reject_a_selected_identity_replaced_while_waiting() {
        let root = tempfile::tempdir().unwrap();
        crate::host_platform::in_instance(root.path().to_owned(), async {
            let agent = configure(
                "alice",
                &[("folder".into(), root.path().to_string_lossy().into_owned())],
                true,
                None,
            )
            .await
            .unwrap();
            let directory = root.path().join("agents/alice");
            let lock = crate::host_lifecycle::SetupLock::acquire_in(&directory, None).unwrap();
            let edit = saved_mount(&agent, "remove", "/mnt/old");
            let change = async {
                let path = policy_path().unwrap();
                let _policy = crate::approvals::lock_policy(&path).unwrap();
                let mut document = read_document(&path).unwrap();
                document["agents"]["alice"]["agent_id"] =
                    value(format!("ag-{}", uuid::Uuid::new_v4().simple()));
                save_document(&path, &document).unwrap();
                let replaced = std::fs::read(&path).unwrap();
                drop(lock);
                replaced
            };
            let (rejected, replaced) = tokio::join!(edit, change);
            assert!(
                rejected
                    .unwrap_err()
                    .to_string()
                    .contains("identity changed")
            );
            assert_eq!(std::fs::read(policy_path().unwrap()).unwrap(), replaced);
        })
        .await;
    }

    #[tokio::test]
    async fn retirement_preflight_names_existing_approval_dependencies_before_stopping() {
        let root = tempfile::tempdir().unwrap();
        crate::host_platform::in_instance(root.path().to_owned(), async {
            let options = [("folder".into(), root.path().to_string_lossy().into_owned())];
            let alice = configure("alice", &options, true, None).await.unwrap();
            let bob = configure("bob", &options, true, None).await.unwrap();
            let mut delegation: crate::policy::delegation::Delegation = serde_json::from_value(json!({
                "reviewers":[{"name":bob.name,"agent_id":bob.id}],
                "beneficiaries":[{"name":alice.name,"agent_id":alice.id}],
                "scopes":[{"type":"network_egress","host":"example.com","ports":[443],"all_ports":false,"actions":["request"]}],
                "expires_at":null,"grant_seconds":null,"gateway_once":true,"acknowledgment":null
            })).unwrap();
            delegation.acknowledgment = Some(delegation.revision());
            let path = policy_path().unwrap();
            let mut document = read_document(&path).unwrap();
            document["approval_delegations"]["local"] = value(serde_json::to_string(&delegation).unwrap());
            validate_document(&path, &document).unwrap();
            save_document(&path, &document).unwrap();
            let original = std::fs::read(&path).unwrap();
            let run = root.path().join("agents/alice/runtime.json");
            std::fs::write(&run, b"unverified runtime must be preserved").unwrap();
            let result = crate::host_lifecycle::retire(&alice, true).await.unwrap();
            assert_eq!(result["ok"], false);
            assert_eq!(result["failed_stage"], "preflight");
            assert!(result["error"].as_str().unwrap().contains("delegation local"));
            assert_eq!(std::fs::read(&path).unwrap(), original);
            assert_eq!(std::fs::read(&run).unwrap(), b"unverified runtime must be preserved");
        }).await;
    }

    #[tokio::test]
    async fn first_use_rename_preserves_acknowledged_delegation_identity_scope_and_expiry() {
        let root = tempfile::tempdir().unwrap();
        crate::host_platform::in_instance(root.path().to_owned(), async {
            let options = [("folder".into(), root.path().to_string_lossy().into_owned())];
            let alice = configure("alice", &options, true, None).await.unwrap();
            let bob = configure("bob", &options, true, None).await.unwrap();
            let mut delegation: crate::policy::delegation::Delegation = serde_json::from_value(json!({
                "reviewers":[{"name":bob.name,"agent_id":bob.id}],
                "beneficiaries":[{"name":alice.name,"agent_id":alice.id}],
                "scopes":[{"type":"network_egress","host":"example.com","ports":[443],"all_ports":false,"actions":["request"]}],
                "expires_at":"2027-01-01T00:00:00Z","grant_seconds":120,"gateway_once":true,"acknowledgment":null
            })).unwrap();
            delegation.acknowledgment = Some(delegation.revision());
            let path = policy_path().unwrap();
            let mut document = read_document(&path).unwrap();
            document["approval_delegations"]["local"] = value(serde_json::to_string(&delegation).unwrap());
            let mut support: crate::policy::support::Grant = serde_json::from_value(json!({
                "instance_id":"test-instance","support":{"name":bob.name,"agent_id":bob.id},
                "targets":[{"name":alice.name,"agent_id":alice.id}],"guest_admin":false,
                "guest_logs":[],"lifecycle":[],"expires_at":"2027-01-01T00:00:00Z","acknowledgment":null
            })).unwrap();
            support.acknowledgment = Some(support.revision());
            document["support_grants"]["support"] = value(serde_json::to_string(&support).unwrap());
            save_document(&path, &document).unwrap();
            let policy = crate::policy::Policy::from_native_path(&path).unwrap();
            let run = json!({"agent":alice.name,"agent_id":alice.id,"run_id":"0123456789abcdef0123456789abcdef"});
            let action = json!({"kind":"network_allow","agent":alice.name,"agent_id":alice.id,"run":run,"host":"example.com","port":443,"network_action":"request"});
            let issued = crate::policy::delegation::IssuedAccess {
                delegation:"local".into(),delegation_revision:delegation.revision(),
                reviewer:delegation.reviewers[0].clone(),beneficiary:serde_json::from_value(run).unwrap(),
                approval_id:"apr-0123456789abcdef0123456789abcdef".into(),
                policy_revision:crate::approvals::pending::revision(&policy,&action).unwrap(),
                action,expires_at:Some("2027-01-01T00:00:00Z".into()),option:"run".into(),
            };
            assert!(issued.source_applicable(&policy));
            document["agents"]["alice"]["network_grants"][&issued.approval_id] = value(serde_json::to_string(&issued).unwrap());
            let mut stale = issued.clone();
            stale.approval_id = "apr-1123456789abcdef0123456789abcdef".into();
            stale.policy_revision = "f".repeat(64);
            assert!(!stale.source_applicable(&policy));
            document["agents"]["alice"]["network_grants"][&stale.approval_id] = value(serde_json::to_string(&stale).unwrap());
            save_document(&path,&document).unwrap();
            let owner = RemovalPolicy::acquire().await.unwrap();
            let renamed = owner.rename_definition(&alice, "readable", true).unwrap();
            let policy = crate::policy::Policy::from_native_path(&path).unwrap();
            let current = &policy.delegations()["local"];
            assert_eq!(current.beneficiaries[0].name, "readable");
            assert_eq!(current.beneficiaries[0].agent_id, alice.id);
            assert_eq!(json!(current.scopes), json!(delegation.scopes));
            assert_eq!(current.expires_at, delegation.expires_at);
            assert_eq!(current.grant_seconds, delegation.grant_seconds);
            assert_eq!(current.acknowledgment.as_deref(), Some(current.revision().as_str()));
            assert_eq!(policy.evidence_agent_id("readable"), Some(alice.id.as_str()));
            assert!(policy.evidence_agent_id("alice").is_none());
            let current_support = policy.support_grants().remove("support").unwrap();
            assert_eq!(current_support.targets[0].name,"readable");
            assert_eq!(current_support.targets[0].agent_id,alice.id);
            assert_eq!(current_support.expires_at,support.expires_at);
            assert_eq!(current_support.guest_admin,support.guest_admin);
            assert!(current_support.active());
            let grants = policy.issued_access("readable","network_grants");
            let current_issued = grants.iter().find(|grant|grant.approval_id==issued.approval_id).unwrap();
            assert!(current_issued.source_applicable(&policy));
            assert_eq!(current_issued.beneficiary.agent,"readable");
            assert_eq!(current_issued.beneficiary.run_id,issued.beneficiary.run_id);
            assert_eq!(current_issued.expires_at,issued.expires_at);
            assert_eq!(current_issued.action["host"],issued.action["host"]);
            let retained_stale = grants.iter().find(|grant|grant.approval_id==stale.approval_id).unwrap();
            assert!(!retained_stale.source_applicable(&policy));
            assert_eq!(retained_stale.expires_at,stale.expires_at);
            // A stale grant can retain the original name's policy/delegation
            // revisions. Returning to that name must not make it current again.
            let mut older = issued.clone();
            older.approval_id = stale.approval_id.clone();
            older.beneficiary.agent = "readable".into();
            older.action["agent"] = json!("readable");
            older.action["run"]["agent"] = json!("readable");
            assert!(!older.source_applicable(&policy));
            let mut document = read_document(&path).unwrap();
            document["agents"]["readable"]["network_grants"][&older.approval_id] = value(serde_json::to_string(&older).unwrap());
            save_document(&path,&document).unwrap();
            let restored = owner.rename_definition(&renamed,"alice",true).unwrap();
            let restored_policy = crate::policy::Policy::from_native_path(&path).unwrap();
            let restored_grants = restored_policy.issued_access("alice","network_grants");
            let inactive = restored_grants.iter().find(|grant|grant.approval_id==older.approval_id).unwrap();
            assert!(!inactive.source_applicable(&restored_policy));
            assert_eq!(inactive.expires_at,issued.expires_at);
            // Invalid acknowledgments cannot be converted into new authority by rename.
            let mut document = read_document(&path).unwrap();
            delegation.acknowledgment = None;
            document["approval_delegations"]["local"] = value(serde_json::to_string(&delegation).unwrap());
            let invalid = document.to_string();
            std::fs::write(&path,&invalid).unwrap();
            assert!(owner.rename_definition(&restored,"another",true).is_err());
            assert_eq!(std::fs::read_to_string(&path).unwrap(),invalid);
        }).await;
    }

    #[tokio::test]
    async fn private_storage_removal_rechecks_mounts_after_acquiring_the_final_policy_lock() {
        for storage in ["home", "disks"] {
            let root = tempfile::tempdir().unwrap();
            std::fs::create_dir(root.path().join("data")).unwrap();
            std::fs::write(root.path().join("config.toml"), "listeners = []\n").unwrap();
            crate::host_platform::in_instance(root.path().to_owned(), async {
                let options = [("folder".into(), root.path().to_string_lossy().into_owned())];
                let alice = configure("alice", &options, true, None).await.unwrap();
                configure("bob", &options, true, None).await.unwrap();
                let shared = root.path().join(format!("agents/alice/{storage}/shared"));
                std::fs::create_dir_all(&shared).unwrap();
                let evidence = shared.join("project.txt");
                std::fs::write(&evidence, b"preserve me").unwrap();

                let path = policy_path().unwrap();
                let other_policy = path.clone();
                let mount = format!("{}:/reference:ro", shared.display());
                let expected_mount = mount.clone();
                // Schedule a competing writer after the first preflight and just
                // before removal acquires its final policy lock.
                crate::approvals::before_next_policy_lock(path.clone(), move || {
                    crate::approvals::before_next_policy_lock(other_policy.clone(), move || {
                        let _lock = crate::approvals::lock_policy(&other_policy).unwrap();
                        let mut document = read_document(&other_policy).unwrap();
                        edit_mounts(&mut document["agents"]["bob"], "/reference", Some(&mount))
                            .unwrap();
                        validate_document(&other_policy, &document).unwrap();
                        save_document(&other_policy, &document).unwrap();
                    });
                });

                let result = crate::host_lifecycle::remove(&alice, true, false)
                    .await
                    .unwrap();
                assert_eq!(result["failed_stage"], "home_preflight", "{result}");
                assert_eq!(result["definition_removed"], false);
                assert!(
                    result["error"]
                        .as_str()
                        .unwrap()
                        .contains("Use --keep-home")
                );
                assert_eq!(std::fs::read(&evidence).unwrap(), b"preserve me");
                let agents = list().unwrap();
                assert_eq!(agents[0].id, alice.id);
                assert_eq!(agents[1].mounts, [expected_mount]);
            })
            .await;
        }
    }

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
