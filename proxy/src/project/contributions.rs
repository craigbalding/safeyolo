//! Policy contributions of one locally selected deployment. The policy owner
//! retains these facts with its reviewed candidate and authorizes every write.
use crate::{Candidate, adoption::Deployment};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use toml::Value;
use toml_edit::{DocumentMut, Item};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Change {
    pub path: Vec<String>,
    pub before: Option<Value>,
    pub after: Option<Value>,
}

fn document(source: &str) -> Result<Value, String> {
    toml::from_str(source).map_err(|error| error.to_string())
}

fn at<'a>(document: &'a Value, path: &[String]) -> Option<&'a Value> {
    path.iter().try_fold(document, |value, key| value.get(key))
}

/// Tables are compared by field; sequences remain native policy values.
pub fn changes(before: &str, after: &str) -> Result<Vec<Change>, String> {
    fn visit(
        before: Option<&Value>,
        after: Option<&Value>,
        path: &mut Vec<String>,
        out: &mut Vec<Change>,
    ) {
        if before == after {
            return;
        }
        if before.is_none_or(Value::is_table) && after.is_none_or(Value::is_table) {
            let keys: BTreeSet<_> = before
                .into_iter()
                .chain(after)
                .filter_map(Value::as_table)
                .flat_map(|table| table.keys())
                .collect();
            for key in keys {
                path.push(key.clone());
                visit(
                    before.and_then(|v| v.get(key)),
                    after.and_then(|v| v.get(key)),
                    path,
                    out,
                );
                path.pop();
            }
        } else {
            out.push(Change {
                path: path.clone(),
                before: before.cloned(),
                after: after.cloned(),
            });
        }
    }
    let mut out = Vec::new();
    visit(
        Some(&document(before)?),
        Some(&document(after)?),
        &mut Vec::new(),
        &mut out,
    );
    Ok(out)
}

fn set(document: &mut Item, path: &[String], value: Option<&Value>) -> Result<(), String> {
    let Some((key, rest)) = path.split_first() else {
        return Err("empty policy contribution path".into());
    };
    if document.is_none() {
        *document = Item::Table(toml_edit::Table::new());
    }
    let table = document
        .as_table_like_mut()
        .ok_or("policy contribution parent is no longer a table")?;
    if rest.is_empty() {
        if let Some(value) = value {
            let wrapper =
                Value::Table(toml::map::Map::from_iter([("value".into(), value.clone())]));
            let mut parsed: DocumentMut = toml::to_string(&wrapper)
                .map_err(|e| e.to_string())?
                .parse::<DocumentMut>()
                .map_err(|e| e.to_string())?;
            table.insert(
                key,
                parsed
                    .remove("value")
                    .ok_or("policy contribution unavailable")?,
            );
        } else {
            table.remove(key);
        }
    } else {
        if !table.contains_key(key) {
            table.insert(key, Item::Table(toml_edit::Table::new()));
        }
        set(
            table.get_mut(key).ok_or("policy contribution missing")?,
            rest,
            value,
        )?;
        if table
            .get(key)
            .and_then(Item::as_table_like)
            .is_some_and(|t| t.is_empty())
        {
            table.remove(key);
        }
    }
    Ok(())
}

/// Withdraw only still-owned fields. Shared contributions and intervening edits
/// stay with their current owner; their values are never silently restored.
pub fn withdraw(
    source: &str,
    owned: &[Change],
    shared: &BTreeSet<Vec<String>>,
) -> Result<String, String> {
    let current = document(source)?;
    let mut output: DocumentMut = source.parse::<DocumentMut>().map_err(|e| e.to_string())?;
    for change in owned {
        if !shared.contains(&change.path) && at(&current, &change.path) == change.after.as_ref() {
            set(output.as_item_mut(), &change.path, change.before.as_ref())?;
        }
    }
    Ok(output.to_string())
}

/// Identify contributions that another adopted deployment still requests.
pub fn shared_paths(
    owned: &[Change],
    candidate: &Candidate,
    deployment: &Deployment,
) -> Result<BTreeSet<Vec<String>>, String> {
    // This is a read of retained requests, not an adoption of the peer. Empty
    // agent tables let composition map its fixed fields without requiring a
    // missing or replaced peer agent to be configured in current policy.
    let mut baseline = DocumentMut::new();
    let mut agents = toml_edit::Table::new();
    for actual in deployment.agents.values() {
        agents.insert(actual, Item::Table(toml_edit::Table::new()));
    }
    baseline.insert("agents", Item::Table(agents));
    let requested = document(&crate::adoption::compose(
        candidate,
        &baseline.to_string(),
        deployment,
    )?)?;
    Ok(owned
        .iter()
        .filter(|change| at(&requested, &change.path).is_some())
        .map(|change| change.path.clone())
        .collect())
}

pub fn update(
    source: &str,
    owned: &[Change],
    shared: &BTreeSet<Vec<String>>,
    candidate: &Candidate,
    deployment: &Deployment,
) -> Result<(String, Vec<Change>), String> {
    let baseline = withdraw(source, owned, shared)?;
    let proposed = crate::adoption::compose(candidate, &baseline, deployment)?;
    let current = document(source)?;
    let proposed_values = document(&proposed)?;
    let mut proposed: DocumentMut = proposed.parse::<DocumentMut>().map_err(|e| e.to_string())?;
    for change in owned {
        let actual = at(&current, &change.path);
        let desired = at(&proposed_values, &change.path);
        if actual != change.after.as_ref() && desired != actual {
            if desired == change.after.as_ref() {
                // An unchanged declaration does not restore an owner's edit.
                set(proposed.as_item_mut(), &change.path, actual)?;
            } else {
                return Err(format!(
                    "project contribution {} changed through another owner; inspect current policy and prepare a current review before replacing it",
                    change.path.join(".")
                ));
            }
        }
    }
    let proposed = proposed.to_string();
    let mut next = changes(&baseline, &proposed)?;
    for change in &mut next {
        if let Some(prior) = owned.iter().find(|prior| {
            prior.path == change.path && at(&current, &prior.path) == prior.after.as_ref()
        }) {
            change.before = prior.before.clone();
        }
    }
    Ok((proposed, next))
}

pub fn drift(source: &str, owned: &[Change]) -> Result<Vec<Change>, String> {
    let current = document(source)?;
    Ok(owned
        .iter()
        .filter(|change| at(&current, &change.path) != change.after.as_ref())
        .map(|change| Change {
            path: change.path.clone(),
            before: change.after.clone(),
            after: at(&current, &change.path).cloned(),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn withdrawal_preserves_manual_edits_shared_values_and_unrelated_fields() {
        let before = "# operator comment\n[agents.alice]\nmemory_mb=512\n";
        let adopted = "[agents.alice]\nmemory_mb=1024\n[agents.alice.hosts]\n\"project.test\"={egress=\"allow\"}\n";
        let owned = changes(before, adopted).unwrap();
        let current = adopted.replace("1024", "2048") + "[agents.bob]\nmemory_mb=4096\n";
        let shared = BTreeSet::from([vec![
            "agents".into(),
            "alice".into(),
            "hosts".into(),
            "project.test".into(),
            "egress".into(),
        ]]);
        let retained = document(&withdraw(&current, &owned, &shared).unwrap()).unwrap();
        assert_eq!(
            retained["agents"]["alice"]["memory_mb"].as_integer(),
            Some(2048)
        );
        assert_eq!(
            retained["agents"]["bob"]["memory_mb"].as_integer(),
            Some(4096)
        );
        assert_eq!(
            retained["agents"]["alice"]["hosts"]["project.test"]["egress"].as_str(),
            Some("allow")
        );
        let withdrawn = document(&withdraw(adopted, &owned, &BTreeSet::new()).unwrap()).unwrap();
        assert_eq!(withdrawn, document(before).unwrap());
        assert_eq!(drift(&current, &owned).unwrap().len(), 1);
    }

    #[test]
    fn inline_tables_dotted_names_and_sequence_values_round_trip() {
        let before = "[hosts]\n\"a.b\"={egress=\"deny\",unknown_creds=\"prompt\"}\n";
        let after = before.replace("deny", "allow")
            + "[[permissions]]\naction=\"network\"\nresource=\"example.test\"\n";
        let owned = changes(before, &after).unwrap();
        assert_eq!(
            document(&withdraw(&after, &owned, &BTreeSet::new()).unwrap()).unwrap(),
            document(before).unwrap()
        );
    }
}
