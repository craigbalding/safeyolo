//! Rename a stopped agent and reconcile an interrupted directory/policy change.

use super::*;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Rename {
    previous_name: String,
    name: String,
    agent_id: String,
    operation_id: String,
    completed: bool,
}

fn receipt_path(directory: &Path) -> Option<PathBuf> {
    let agents = directory.parent()?;
    let root = agents.parent()?;
    (agents.file_name()? == "agents").then(|| {
        root.join("data").join(format!(
            "agent-rename-{}.json",
            directory.file_name().unwrap().to_string_lossy()
        ))
    })
}

fn read_receipt(directory: &Path) -> Result<Option<Rename>, Error> {
    let Some(path) = receipt_path(directory) else {
        return Ok(None);
    };
    if !crate::coord_setup::safe(&path, false, Some(0o600))? {
        return Ok(None);
    }
    let receipt: Rename = (|| -> Result<Rename, Error> {
        Ok(serde_json::from_value(read_json(&path)?.ok_or("rename receipt disappeared")?)?)
    })().map_err(|error| format!("Cannot read agent rename record {}: {error}. Preserve and inspect this file before retrying the rename", path.display()))?;
    if !crate::host_platform::valid_agent_name(&receipt.previous_name)
        || !crate::host_platform::valid_agent_name(&receipt.name)
        || ![receipt.previous_name.as_str(), receipt.name.as_str()]
            .iter()
            .any(|name| directory.file_name().is_some_and(|part| part == *name))
    {
        return Err(
            "rename receipt does not match this agent name; existing state was preserved".into(),
        );
    }
    Ok(Some(receipt))
}

impl Rename {
    fn command(&self) -> Result<String, Error> {
        Ok(format!(
            "{} agent rename {} {}",
            current_instance_command()?,
            self.previous_name,
            self.name
        ))
    }

    fn save(&self) -> Result<(), Error> {
        #[cfg(unix)]
        use std::os::unix::fs::DirBuilderExt;
        let bytes = serde_json::to_vec(self)?;
        for name in [&self.previous_name, &self.name] {
            let path =
                receipt_path(&agent_dir(name)).ok_or("rename receipt has no instance directory")?;
            #[cfg(unix)]
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path.parent().unwrap())?;
            #[cfg(windows)]
            crate::host_files::create_private_directory(path.parent().unwrap())?;
            crate::coord_supervisor::atomic_write(&path, &bytes, 0o600)?;
        }
        Ok(())
    }

    fn clear(&self) -> Result<(), Error> {
        for name in [&self.previous_name, &self.name] {
            let directory = agent_dir(name);
            if read_receipt(&directory)?
                .is_some_and(|receipt| receipt.operation_id == self.operation_id)
            {
                std::fs::remove_file(receipt_path(&directory).unwrap())?;
            }
        }
        Ok(())
    }

    fn finish(mut self, already_completed: bool) -> Result<Value, Error> {
        self.completed = true;
        self.save().map_err(|error| format!("agent is named {}, but rename confirmation failed: {error}. Resume {} to reconcile this result", self.name, self.command().unwrap_or_default()))?;
        Ok(
            json!({"renamed":true,"already_completed":already_completed,"previous_name":self.previous_name,"name":self.name,"agent_id":self.agent_id,"operation_id":self.operation_id,"home":agent_dir(&self.name).join("home"),"scope":"Same agent identity, persistent home and policy grants."}),
        )
    }
}

pub(super) fn check_pending(directory: &Path) -> Result<(), Error> {
    if let Some(receipt) = read_receipt(directory)?.filter(|receipt| !receipt.completed) {
        return Err(format!("agent rename is unfinished. Resume {} before another lifecycle or setup action; its identity and home are retained", receipt.command()?).into());
    }
    Ok(())
}

pub(crate) async fn rename(previous_name: &str, name: &str) -> Result<Value, Error> {
    if ![previous_name, name]
        .iter()
        .all(|name| crate::host_platform::valid_agent_name(name))
    {
        return Err("agent names need 1-63 lowercase letters, digits or hyphens, beginning and ending with a letter or digit".into());
    }
    if name == previous_name {
        return Err("the agent already has this name; no state changed".into());
    }
    let source = agent_dir(previous_name);
    let destination = agent_dir(name);
    let mut retained = None;
    for directory in [&source, &destination] {
        if let Some(receipt) = read_receipt(directory)? {
            if receipt.previous_name == previous_name && receipt.name == name {
                if retained
                    .as_ref()
                    .is_some_and(|retained: &Rename| retained.operation_id != receipt.operation_id)
                {
                    return Err(
                        "rename receipts disagree; inspect both saved names before retrying".into(),
                    );
                }
                retained = Some(receipt);
            } else if !receipt.completed {
                return Err(format!(
                    "another rename is unfinished. Resume {} first",
                    receipt.command()?
                )
                .into());
            }
        }
    }
    let agents = crate::host_agents::list()?;
    let selected = agents
        .iter()
        .find(|agent| agent.name == previous_name)
        .cloned();
    let moved = retained.as_ref().is_some_and(|receipt| !receipt.completed)
        && !source.try_exists()?
        && destination.try_exists()?;
    let directory = if moved || selected.is_none() {
        destination.clone()
    } else {
        source.clone()
    };
    if selected.is_none() && !destination.try_exists()? {
        return Err(format!(
            "agent {previous_name} not found; use agent list to inspect saved names"
        )
        .into());
    }
    let _setup =
        tokio::task::spawn_blocking(move || SetupLock::acquire_for_rename(&directory)).await??;
    let policy = crate::host_agents::RemovalPolicy::acquire().await?;
    // Another rename can complete or stop while this caller waits for locks.
    for directory in [&source, &destination] {
        if let Some(receipt) = read_receipt(directory)?.filter(|receipt| !receipt.completed) {
            if receipt.previous_name != previous_name
                || receipt.name != name
                || retained.as_ref().is_some_and(|prior| {
                    !prior.completed && prior.operation_id != receipt.operation_id
                })
            {
                return Err(format!(
                    "another rename is unfinished. Resume {} first",
                    receipt.command()?
                )
                .into());
            }
            retained = Some(receipt);
        }
    }
    let agents = policy.agents()?;
    if selected.is_none() {
        let receipt = retained.ok_or("original agent name is absent and no matching rename result is retained; inspect agent list")?;
        if !agents
            .iter()
            .any(|agent| agent.name == name && agent.id == receipt.agent_id)
            || agents.iter().any(|agent| agent.name == previous_name)
        {
            return Err("saved agent identities changed; the prior rename was not repeated".into());
        }
        return receipt.finish(true);
    }
    let selected = crate::host_agents::refresh(&selected.unwrap())?;
    if retained
        .as_ref()
        .is_some_and(|receipt| !receipt.completed && receipt.agent_id != selected.id)
    {
        return Err(
            "the pending rename belongs to another durable identity; state was preserved".into(),
        );
    }
    policy.rename_definition(&selected, name, false)?;
    let lab = crate::host_platform::config_dir()
        .join("labs")
        .join(previous_name)
        .join("lab-state.json");
    match std::fs::symlink_metadata(&lab) {
        Ok(_) => return Err(format!("this agent has a saved Lab binding at {}. The ordinary agent rename cannot change that Lab's retained intent; its name, identity and home were preserved. Inspect the Lab with {} lab --help", lab.display(), current_instance_command()?).into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("cannot inspect saved Lab binding {}: {error}; rename was not applied", lab.display()).into()),
    }
    let references =
        crate::factory::agent_references(&crate::host_platform::config_dir(), previous_name)?;
    if references["approved_roles"]
        .as_array()
        .is_some_and(|roles| !roles.is_empty())
    {
        return Err("this name is bound in an approved Factory snapshot. Update that binding through the Factory owner before renaming; approved snapshots and agent state were preserved".into());
    }
    let receipt = retained
        .filter(|receipt| !receipt.completed)
        .unwrap_or_else(|| Rename {
            previous_name: previous_name.into(),
            name: name.into(),
            agent_id: selected.id.clone(),
            operation_id: format!("rename-{}", uuid::Uuid::new_v4().simple()),
            completed: false,
        });
    if !moved {
        if std::fs::symlink_metadata(&destination).is_ok() {
            return Err(format!("state already exists for {name}; inspect that name before renaming. Existing state was preserved").into());
        }
        let observed = runtime(&selected).await?;
        if observed["runtime_state"] != "stopped"
            || matches!(
                observed["agent_state"].as_str(),
                Some("running" | "launching")
            )
        {
            return Err(format!(
                "stop {previous_name} before renaming: {} agent stop {previous_name}",
                current_instance_command()?
            )
            .into());
        }
        cleanup_stopped(&selected).await?;
        receipt.save().map_err(|error| {
            format!(
                "could not prepare rename recovery: {error}. State was not moved; resume {}",
                receipt.command().unwrap_or_default()
            )
        })?;
        if let Err(error) = std::fs::rename(&source, &destination) {
            if source.try_exists()? && !destination.try_exists()? {
                receipt.clear()?;
            }
            return Err(format!("rename directory move did not confirm completion: {error}. Inspect {} and {}, then resume {}", source.display(), destination.display(), receipt.command()?).into());
        }
    }
    // Also cover a resumed move interrupted before its original directory sync.
    (|| -> Result<(), Error> {
        std::fs::File::open(destination.parent().ok_or("agent state has no parent")?)?.sync_all()?;
        Ok(())
    })().map_err(|error| format!("agent state moved to {}, but its directory sync failed: {error}. Resume {} before another lifecycle action", destination.display(), receipt.command().unwrap_or_default()))?;
    if let Err(error) = policy.rename_definition(&selected, name, true) {
        let agents = policy.agents().map_err(|read| format!("rename outcome is uncertain: {error}; saved identities could not be read: {read}. Resume {} after repairing that read", receipt.command().unwrap_or_default()))?;
        if agents
            .iter()
            .any(|agent| agent.name == previous_name && agent.id == selected.id)
        {
            if let Err(rollback) = std::fs::rename(&destination, &source) {
                return Err(format!("rename save failed: {error}; directory restoration failed: {rollback}. State remains at {}. Resume {} after inspecting the two paths", destination.display(), receipt.command()?).into());
            }
            receipt.clear()?;
        }
        return Err(format!(
            "rename save did not confirm completion: {error}. Inspect both names and resume {}",
            receipt.command()?
        )
        .into());
    }
    receipt.finish(false)
}
