//! Core Factory snapshot schema, staging verification, and work resolution.
//! Interactive setup, role orchestration, doctor, and CLI live in
//! `safeyolo-coord-runtime`.

pub mod work;

use crate::{Error, coord_setup, coord_supervisor, host_platform};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub const HELP: &str = crate::cli_spec::usage::FACTORY;

fn codex() -> String {
    "codex".into()
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Role {
    pub agent: String,
    #[serde(default = "codex")]
    pub harness: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repair: Option<coord_supervisor::Repair>,
    pub contract: String,
    pub contract_bytes: usize,
    pub contract_sha256: String,
    pub contract_text: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub schema: String,
    pub name: String,
    pub room: String,
    pub roles: BTreeMap<String, Role>,
    #[serde(default)]
    pub handoffs: Vec<coord_supervisor::Handoff>,
    pub operator_input: coord_supervisor::OperatorInput,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub updates: Vec<coord_supervisor::Update>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work: Option<work::Policy>,
}

pub fn named(name: &str) -> Result<(), Error> {
    if !coord_supervisor::simple_name(name) || [".", ".."].contains(&name) {
        return Err("Factory and role names must be simple names".into());
    }
    Ok(())
}
pub fn read(path: &Path) -> Result<Vec<u8>, Error> {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(format!("Factory input must be a regular file: {}", path.display()).into());
    }
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(2 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 2 * 1024 * 1024 {
        return Err("Factory input exceeds the existing two MiB staging bound".into());
    }
    Ok(bytes)
}
impl Snapshot {
    pub fn validate(&self) -> Result<(), Error> {
        named(&self.name)?;
        named(&self.room)?;
        if self.roles.is_empty() {
            return Err("Factory roles are empty".into());
        }
        if let Some(work) = &self.work {
            work.validate(self)?;
        }
        let mut agents = BTreeSet::new();
        let value = serde_json::to_value(self)?;
        for (name, role) in &self.roles {
            named(name)?;
            if !host_platform::valid_agent_name(&role.agent) {
                return Err(format!(
                    "role {name}: agent name does not match the agent naming rules"
                )
                .into());
            }
            if !agents.insert(&role.agent) {
                return Err("one agent is bound to more than one Factory role".into());
            }
            if self.room == format!("{}-agent", role.agent) {
                return Err(
                    "shared Factory room cannot replace a role's private agent room".into(),
                );
            }
            if role.contract.is_empty()
                || Path::new(&role.contract).is_absolute()
                || role.contract_bytes != role.contract_text.len()
                || role.contract_sha256 != coord_setup::sha256(role.contract_text.as_bytes())
            {
                return Err(
                    format!("role {name}: contract content identity does not match").into(),
                );
            }
            // Reuse the supervised guest's authoritative graph, argument and
            // role-binding validation instead of a second contract evaluator.
            coord_setup::factory_config(&value, &role.agent, name, &role.harness)?;
        }
        Ok(())
    }
    pub fn bytes(&self) -> Result<Vec<u8>, Error> {
        let mut bytes =
            serde_json::to_vec(&coord_setup::sorted_json(&serde_json::to_value(self)?))?;
        bytes.push(b'\n');
        if bytes.len() > 2 * 1024 * 1024 {
            return Err("Factory snapshot exceeds the existing staging bound".into());
        }
        Ok(bytes)
    }
    pub fn id(&self) -> Result<String, Error> {
        Ok(coord_setup::sha256(&self.bytes()?))
    }
    pub fn agents(&self) -> Vec<String> {
        self.roles.values().map(|role| role.agent.clone()).collect()
    }
    pub fn operator_agent(&self) -> &str {
        &self.roles[&self.operator_input.to].agent
    }
}

pub fn direction_binding(
    root: &Path,
    name: &str,
    snapshot_id: &str,
    kind: Option<&str>,
) -> Result<Snapshot, Error> {
    let (snapshot, _) = approved(root, name)?;
    if snapshot.id()? != snapshot_id
        || kind.is_some_and(|kind| {
            !snapshot
                .operator_input
                .types
                .iter()
                .any(|allowed| allowed == kind)
        })
    {
        return Err("approved factory snapshot or direction type changed".into());
    }
    Ok(snapshot)
}

pub fn load_file(path: &Path) -> Result<Snapshot, Error> {
    let path = path.canonicalize()?;
    definition(std::str::from_utf8(&read(&path)?)?, |source| {
        Ok(String::from_utf8(read(
            &path
                .parent()
                .ok_or("Factory file has no parent")?
                .join(source)
                .canonicalize()?,
        )?)?)
    })
}

/// Compile the same Factory definition from retained project inputs. Only the
/// caller's input resolver may read contracts; validation never follows paths.
pub fn definition(
    source: &str,
    mut contract: impl FnMut(&str) -> Result<String, Error>,
) -> Result<Snapshot, Error> {
    let mut raw = crate::policy::parse_toml_document(source)?;
    let roles = raw["roles"]
        .as_object_mut()
        .ok_or("Factory roles must be a table")?;
    for (name, entry) in roles {
        let fields = entry
            .as_object_mut()
            .ok_or("Factory role must be a table")?;
        if fields
            .keys()
            .any(|key| !["agent", "harness", "args", "repair", "contract"].contains(&key.as_str()))
        {
            return Err(format!("role {name}: unknown contract field").into());
        }
        let source = fields
            .get("contract")
            .and_then(Value::as_str)
            .filter(|p| !p.is_empty() && !Path::new(p).is_absolute())
            .ok_or("role contract must be an explicit relative path")?;
        let text = contract(source)?;
        fields.insert("contract_bytes".into(), json!(text.len()));
        fields.insert(
            "contract_sha256".into(),
            json!(coord_setup::sha256(text.as_bytes())),
        );
        fields.insert("contract_text".into(), json!(text));
    }
    let mut snapshot: Snapshot = serde_json::from_value(raw)?;
    for handoff in &mut snapshot.handoffs {
        if handoff.response_to.is_empty() {
            handoff.response_to.push(handoff.source.clone());
        }
    }
    snapshot.validate()?;
    Ok(snapshot)
}

pub fn check_project(source: &str, contracts: &BTreeMap<String, Vec<u8>>) -> Result<(), Error> {
    definition(source, |path| {
        Ok(String::from_utf8(
            contracts
                .get(path)
                .ok_or("Factory contract input is unresolved")?
                .clone(),
        )?)
    })?
    .id()?;
    Ok(())
}

/// Resolve the exact adopted contract through the ordinary Factory parser.
/// Local names do not rewrite the retained Markdown or harness/model arguments.
pub fn project_snapshot(
    root: &Path,
    candidate: &safeyolo_project::Candidate,
    reference: &str,
    deployment: &safeyolo_project::adoption::Deployment,
) -> Result<Snapshot, Error> {
    let file = candidate
        .files
        .get(reference)
        .ok_or("adopted Factory input missing")?;
    let mut snapshot = definition(std::str::from_utf8(&file.bytes)?, |path| {
        let selected = candidate
            .dependencies
            .get(reference)
            .and_then(|edges| edges.get(path))
            .and_then(|key| candidate.files.get(key))
            .ok_or("adopted Factory contract missing")?;
        Ok(String::from_utf8(selected.bytes.clone())?)
    })?;
    let requested = safeyolo_project::lifecycle::agent_settings(candidate, deployment)?;
    for role in snapshot.roles.values_mut() {
        role.agent = deployment
            .agents
            .get(&role.agent)
            .ok_or_else(|| {
                format!(
                    "bind logical Factory agent {} through project review --agent",
                    role.agent
                )
            })?
            .clone();
        for (field, value) in role_settings(root, role)? {
            if requested[&role.agent]
                .get(&field)
                .is_some_and(|fixed| *fixed != value)
            {
                return Err(format!("Factory setting {field} for agent {} conflicts with the adopted fixed requirement; correct and readopt the definitions before preparation",role.agent).into());
            }
        }
    }
    if let Some(room) = deployment.rooms.get(&snapshot.room) {
        snapshot.room = room.clone();
    }
    snapshot.validate()?;
    Ok(snapshot)
}

pub fn directory(root: &Path, name: &str) -> Result<PathBuf, Error> {
    named(name)?;
    for path in [
        root.join("factories"),
        root.join("factories").join(name),
        root.join("factories").join(name).join("snapshots"),
    ] {
        coord_setup::safe(&path, true, None)?;
    }
    Ok(root.join("factories").join(name))
}

pub fn approve(root: &Path, snapshot: &Snapshot) -> Result<PathBuf, Error> {
    let id = snapshot.id()?;
    let directory = directory(root, &snapshot.name)?;
    let snapshots = directory.join("snapshots");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&snapshots)?;
    let path = snapshots.join(format!("{id}.json"));
    let bytes = snapshot.bytes()?;
    match fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)
    {
        Ok(mut file) => {
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::File::open(&snapshots)?.sync_all()?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            if read(&path)? != bytes {
                return Err("immutable Factory snapshot collision".into());
            }
        }
        Err(error) => return Err(error.into()),
    }
    coord_supervisor::atomic_write(
        &directory.join("approved"),
        format!("{id}\n").as_bytes(),
        0o600,
    )?;
    Ok(path)
}

pub fn approved(root: &Path, name: &str) -> Result<(Snapshot, PathBuf), Error> {
    let directory = directory(root, name)?;
    let pointer = String::from_utf8(read(&directory.join("approved"))?)?;
    load_snapshot(root, name, pointer.trim())
}

pub fn agent_references(root: &Path, agent: &str) -> Result<Value, Error> {
    let directory = root.join("factories");
    let mut references = Vec::new();
    if directory.try_exists()? {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() || !entry.path().join("approved").try_exists()? {
                continue;
            }
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| "invalid factory name")?;
            let (snapshot, path) = approved(root, &name)?;
            for (role, definition) in &snapshot.roles {
                if definition.agent == agent {
                    references.push(json!({"factory":name,"role":role,"snapshot":path}));
                }
            }
        }
    }
    references.sort_by_key(|reference| reference.to_string());
    Ok(
        json!({"state":"observed","approved_roles":references,"scope":"Approved local snapshots refer to agent names and remain unchanged."}),
    )
}

pub fn load_snapshot(root: &Path, name: &str, id: &str) -> Result<(Snapshot, PathBuf), Error> {
    let directory = directory(root, name)?;
    if id.len() != 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid approved Factory snapshot ID".into());
    }
    let path = directory.join("snapshots").join(format!("{id}.json"));
    let snapshot: Snapshot = serde_json::from_slice(&read(&path)?)?;
    snapshot.validate()?;
    if snapshot.name != name || snapshot.id()? != id {
        return Err("approved Factory snapshot content identity does not match".into());
    }
    Ok((snapshot, path))
}

pub fn home(root: &Path, role: &Role) -> PathBuf {
    root.join("agents").join(&role.agent).join("home")
}

pub fn setup_script(root: &Path, harness: &str) -> Result<PathBuf, Error> {
    let path = root
        .join("assets/contrib")
        .join(format!("{harness}-coord-host-setup.sh"));
    if !path.is_file() || path.metadata()?.permissions().mode() & 0o111 == 0 {
        return Err(format!(
            "required role setup executable is missing: {}; reinstall SafeYolo assets",
            path.display()
        )
        .into());
    }
    Ok(path)
}

pub fn role_settings(root: &Path, role: &Role) -> Result<Vec<(String, Value)>, Error> {
    let mut fields = vec![
        ("launcher".into(), json!("supervisor")),
        (
            "host_script".into(),
            json!(
                setup_script(root, &role.harness)?
                    .to_str()
                    .ok_or("setup path must be UTF-8")?
            ),
        ),
    ];
    if let Some(args) = &role.args {
        fields.push(("user_default_args".into(), json!(args)));
    }
    Ok(fields)
}

/// Only host preparation writes this selection; guest staging is not authority
/// to select a trusted dispatcher or its configuration.
pub fn host_supervisor_config(
    root: &Path,
    agent: &str,
) -> Result<Option<coord_supervisor::Config>, Error> {
    let path = root
        .join("agents")
        .join(agent)
        .join("coord-supervisor-config.json");
    if !path.try_exists()? {
        return Ok(None);
    }
    let config = coord_supervisor::Config::load(&path)?;
    let binding = config
        .factory
        .as_ref()
        .ok_or("host supervisor requires an approved Factory selection")?;
    let (snapshot, _) = approved(root, &binding.name)?;
    if snapshot.id()? != binding.snapshot_id {
        return Err("host supervisor selection differs from the approved snapshot; prepare the selected Factory".into());
    }
    let role = snapshot
        .roles
        .get(&binding.role)
        .ok_or("host supervisor role is absent")?;
    if role.agent != agent {
        return Err("host supervisor agent differs".into());
    }
    let expected = coord_setup::factory_config(
        &serde_json::to_value(&snapshot)?,
        agent,
        &binding.role,
        &role.harness,
    )?;
    if serde_json::to_value(&config)? != serde_json::to_value(&expected)? {
        return Err("host supervisor configuration differs from the approved snapshot".into());
    }
    staged(root, &snapshot, &binding.role, role)?;
    Ok(Some(expected))
}

pub fn staged(root: &Path, snapshot: &Snapshot, role_name: &str, role: &Role) -> Result<(), Error> {
    let home = home(root, role);
    for directory in [&home, &home.join(".safeyolo")] {
        if !coord_setup::safe(directory, true, None)? {
            return Err("required Factory staging directory is missing".into());
        }
    }
    let config = coord_supervisor::Config::load(&home.join(".safeyolo/coord-supervisor.json")).map_err(|_| "staged role configuration is invalid; inspect its coord-supervisor.json inside the agent")?;
    let expected = coord_setup::factory_config(
        &serde_json::to_value(snapshot)?,
        &role.agent,
        role_name,
        &role.harness,
    )?;
    if serde_json::to_value(&config)? != serde_json::to_value(&expected)? {
        return Err("staged role configuration differs from the approved contract".into());
    }
    let baseline = read(&root.join("assets/docs/AGENTS.md"))?;
    let expected_instructions = format!(
        "{}\n\n---\n\n{}",
        std::str::from_utf8(&baseline)?.trim_end(),
        role.contract_text.trim_start()
    );
    if read(&home.join(".safeyolo/AGENTS.md"))? != expected_instructions.as_bytes() {
        return Err("staged role instructions differ from the approved contract".into());
    }
    let executable = home.join(".safeyolo/safeyolo-coord");
    if !coord_setup::safe(&executable, false, None)? {
        return Err(format!(
            "required role executable is missing: {}",
            executable.display()
        )
        .into());
    }
    let expected_size = root.join("assets/guest/safeyolo-coord").metadata()?.len();
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&executable)?;
    let metadata = file.metadata()?;
    let mut input = file.take(expected_size + 1);
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buffer = [0u8; 65536];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    let observed: String = digest
        .finish()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if metadata.len() != expected_size
        || metadata.permissions().mode() & 0o111 == 0
        || observed
            != String::from_utf8(read(&root.join("assets/guest/safeyolo-coord.sha256"))?)?.trim()
    {
        return Err("staged role executable differs from the installed artifact".into());
    }
    if role.harness == "pi" {
        for directory in [
            home.join(".pi"),
            home.join(".pi/agent"),
            home.join(".pi/agent/extensions"),
        ] {
            if !coord_setup::safe(&directory, true, None)? {
                return Err("staged Pi Coord extension directory is missing".into());
            }
        }
    }
    if role.harness == "pi"
        && read(&home.join(".pi/agent/extensions/safeyolo-coord.ts"))?
            != read(&root.join("assets/contrib/pi-coord-extension.ts"))?
    {
        return Err("staged Pi Coord extension differs from the installed adapter".into());
    }
    staged_command(root, &home, &role.harness)
        .map_err(|error| format!("staged role command is invalid: {error}"))?;
    Ok(())
}

pub fn staged_command(root: &Path, home: &Path, harness: &str) -> Result<(), Error> {
    // Compare the complete launcher emitted by the installed setup script,
    // using the same transformation as setup, rather than shell substrings.
    let source = if harness == "codex" {
        String::from_utf8(read(&root.join("assets/contrib/codex-command.sh"))?)?
    } else {
        let template = String::from_utf8(read(
            &root.join(format!("assets/contrib/{harness}-host-setup.sh")),
        )?)?;
        template
            .split_once("<<'EOF'\n")
            .and_then(|(_, body)| body.split_once("\nEOF\n"))
            .map(|(body, _)| format!("{body}\n"))
            .ok_or("installed harness launcher template is missing")?
    };
    let expected = coord_setup::supervised_launcher_source(&source, harness)?;
    let entry = home.join(".safeyolo-command");
    let executable = |path: &Path| -> Result<Vec<u8>, Error> {
        if !coord_setup::safe(path, false, None)?
            || fs::metadata(path)?.permissions().mode() & 0o111 == 0
        {
            return Err(format!("missing or non-executable {}", path.display()).into());
        }
        read(path)
    };
    let command = executable(&entry)?;
    if command == crate::guest_commands::WRAPPER {
        let payload = home.join(".safeyolo-command.payload");
        if executable(&payload)? != expected.as_bytes() {
            return Err("wrapped payload differs from the installed supervised launcher".into());
        }
        let share = home
            .parent()
            .ok_or("agent directory is missing")?
            .join("config-share");
        if !coord_setup::safe(&share, true, None)? {
            return Err("wrapped command launch context is missing".into());
        }
        let context: Value =
            serde_json::from_slice(&read(&share.join("host-launch-context.json"))?)?;
        if context["command_payloads"][".safeyolo-command"]
            != crate::guest_commands::payload_identity(&payload)?
        {
            return Err("wrapped command payload identity differs from its launch context".into());
        }
    } else if command != expected.as_bytes() {
        return Err(
            "entry differs from the installed supervised launcher or guest command wrapper".into(),
        );
    }
    Ok(())
}

pub fn staged_binding(root: &Path, agent: &Role) -> Result<Value, Error> {
    let home = home(root, agent);
    for directory in [&home, &home.join(".safeyolo")] {
        coord_setup::safe(directory, true, None)?;
    }
    let config = coord_supervisor::Config::load(&home.join(".safeyolo/coord-supervisor.json")).map_err(|_| "staged role configuration is invalid; inspect its coord-supervisor.json inside the agent")?;
    let binding = config.factory.ok_or("staged role has no Factory binding")?;
    let (snapshot, _) = load_snapshot(root, &binding.name, &binding.snapshot_id)?;
    let role = snapshot
        .roles
        .get(&binding.role)
        .ok_or("staged role is absent from its snapshot")?;
    if role.agent != agent.agent {
        return Err("staged Factory agent identity differs".into());
    }
    staged(root, &snapshot, &binding.role, role)?;
    Ok(
        json!({"factory":snapshot.name,"room":snapshot.room,"role":binding.role,"agent":role.agent,"harness":role.harness,"snapshot":snapshot.id()?}),
    )
}
