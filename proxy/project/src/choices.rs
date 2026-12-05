//! Read-only launch discovery and field-specific local selections.
use crate::{Candidate, Choice, Kind, Requirement, RequirementKind, ValueType};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    io,
    path::{Path, PathBuf},
};

/// Discovery has exactly one directory. Never consult a parent, Git metadata,
/// an instance selector in source, or another worktree.
pub fn discover(workspace: &Path, explicit: Option<&Path>) -> io::Result<Option<PathBuf>> {
    if let Some(path) = explicit {
        return std::path::absolute(path).map(Some);
    }
    let path = std::path::absolute(workspace)?.join(".safeyolo/project.toml");
    match std::fs::symlink_metadata(&path) {
        Ok(_) => Ok(Some(path)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub fn value(requirement: &Requirement, input: &str) -> Result<Value, String> {
    let kind = requirement
        .value_type
        .unwrap_or(if requirement.kind == RequirementKind::MemoryMb {
            ValueType::Integer
        } else {
            ValueType::String
        });
    let selected = match kind {
        ValueType::String => json!(input),
        ValueType::Integer => json!(input.parse::<i64>().map_err(|_| "enter an integer")?),
        ValueType::Boolean => json!(input.parse::<bool>().map_err(|_| "enter true or false")?),
    };
    if requirement.choice == Choice::Fixed && requirement.value.as_ref() != Some(&selected) {
        return Err("a fixed requirement cannot change through a local selection".into());
    }
    if requirement.kind == RequirementKind::MemoryMb && selected.as_i64().is_none_or(|v| v <= 0) {
        return Err("memory_mb must be a positive integer".into());
    }
    Ok(selected)
}

pub fn agent_roles(candidate: &Candidate) -> Result<BTreeSet<String>, String> {
    let mut roles = BTreeSet::new();
    for file in candidate
        .files
        .values()
        .filter(|file| matches!(file.kind, Kind::Policy | Kind::Agents | Kind::Grants))
    {
        let document: toml::Value =
            toml::from_str(std::str::from_utf8(&file.bytes).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        if let Some(agents) = document.get("agents").and_then(toml::Value::as_table) {
            roles.extend(agents.keys().cloned());
        }
    }
    roles.extend(
        candidate
            .selections
            .values()
            .filter_map(|s| s.requirement.subject.clone()),
    );
    Ok(roles)
}

/// Exact available before/after control content, separate from the policy
/// owner's effective-authority diff. Binary inputs retain their digest/length.
pub fn source_changes(candidate: &Candidate, previous: Option<&Candidate>) -> Vec<Value> {
    let keys: BTreeSet<_> = candidate
        .files
        .keys()
        .chain(previous.into_iter().flat_map(|p| p.files.keys()))
        .collect();
    keys.into_iter()
        .filter_map(|key| {
            let before = previous.and_then(|p| p.files.get(key));
            let after = candidate.files.get(key);
            if before.map(|f| &f.sha256) == after.map(|f| &f.sha256) {
                return None;
            }
            let content = |file: Option<&crate::RetainedFile>| {
                file.map(|file| {
                    json!({
                        "sha256":file.sha256,"bytes":file.bytes.len(),
                        "text":std::str::from_utf8(&file.bytes).ok(),
                    })
                })
            };
            let selected = after.or(before).expect("source key has a before or after input");
            Some(json!({"reference":key,"selection_kind":if selected.local {"local_capability_requirement"}else{"fixed_definition"},"before":content(before),"after":content(after)}))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_stays_in_the_selected_directory() {
        let parent = tempfile::tempdir().unwrap();
        let child = parent.path().join("child");
        std::fs::create_dir_all(parent.path().join(".safeyolo")).unwrap();
        std::fs::create_dir(&child).unwrap();
        let manifest = parent.path().join(".safeyolo/project.toml");
        std::fs::write(&manifest, "not an instance selector").unwrap();
        assert!(discover(&child, None).unwrap().is_none());
        assert_eq!(
            discover(parent.path(), None).unwrap(),
            Some(manifest.clone())
        );
        assert_eq!(discover(&child, Some(&manifest)).unwrap(), Some(manifest));
    }

    #[test]
    fn choices_keep_types_and_fixed_requirements() {
        let requirement: Requirement =
            toml::from_str("kind='memory_mb'\nchoice='default'\nvalue=512").unwrap();
        assert_eq!(value(&requirement, "1024").unwrap(), json!(1024));
        assert!(value(&requirement, "0").is_err());
        assert!(value(&requirement, "1.5").is_err());
        let fixed = Requirement {
            choice: Choice::Fixed,
            ..requirement
        };
        assert_eq!(value(&fixed, "512").unwrap(), json!(512));
        assert!(value(&fixed, "1024").is_err());
    }
}
