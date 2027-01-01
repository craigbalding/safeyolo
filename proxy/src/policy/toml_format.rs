//! Human-editable TOML formatting and in-place `DocumentMut` merging for `policy.toml`.
//!
//! Policy mutations must preserve operator comments, whitespace, key order, and
//! standard multi-line `[section]` / `[[array]]` tables instead of flattening
//! structured sections into unreadable single-line inline tables.

use super::{LargeIntegerContext, large_integer_marker_value};
use serde_json::{Map, Value};
use toml_edit::{Array, ArrayOfTables, DocumentMut, InlineTable, Item, Table, Value as TomlValue};

/// Merge a JSON object into an existing TOML document in place.
///
/// Existing operator comments, blank lines, and key ordering are preserved.
/// Keys absent from `value` are removed. Top-level and nested objects render as
/// standard multi-line `[section]` tables; existing compact leaf inline tables
/// inside subsections (such as `"api.openai.com" = { allow = ["openai:*"] }`
/// under `[hosts]`) keep their compact single-line form when the updated value
/// is still a flat scalar/array object.
/// Use the document's integer context and restore its markers before saving.
#[expect(
    clippy::result_unit_err,
    reason = "Keep the existing public merge API's success-or-failure result."
)]
pub fn merge_json_into_document(
    document: &mut DocumentMut,
    value: &Value,
    context: &mut LargeIntegerContext,
) -> Result<(), ()> {
    let object = value.as_object().ok_or(())?;
    validate_toml_value(value)?;
    merge_json_into_table(document.as_table_mut(), object, true, context)
}

/// Set or merge a JSON value at a dotted section path (e.g. `["jobs", name]` or
/// `["agents", name, "lifecycle"]`) inside an existing TOML document.
///
/// Intermediate path segments are created as implicit standard tables (or
/// promoted from inline tables if needed) and the target object always renders
/// under a standard `[section.key]` table header while preserving surrounding
/// operator comments.
/// Use the document's integer context and restore its markers before saving.
#[allow(clippy::result_unit_err)]
pub fn set_json_table_entry(
    document: &mut DocumentMut,
    path: &[&str],
    value: &Value,
    context: &mut LargeIntegerContext,
) -> Result<(), ()> {
    let (&leaf, ancestors) = path.split_last().ok_or(())?;
    validate_toml_value(value)?;
    validate_ancestor_path(document.as_table(), ancestors)?;
    let mut promoted_depth = Vec::with_capacity(ancestors.len());
    {
        let mut table = document.as_table_mut();
        for &segment in ancestors {
            let (child, was_promoted) = ensure_standard_table(table, segment)?;
            promoted_depth.push(was_promoted);
            table = child;
        }
        update_table_entry(table, leaf, value, false, context)?;
    }
    // Re-evaluate implicit headers for any promoted inline ancestors now that
    // their descendant segments have also been promoted to standard tables.
    recompute_promoted_ancestors(document.as_table_mut(), ancestors, &promoted_depth);
    Ok(())
}

fn recompute_promoted_ancestors(table: &mut Table, ancestors: &[&str], promoted: &[bool]) {
    let Some((&segment, rest)) = ancestors.split_first() else {
        return;
    };
    let (&was_promoted, rest_promoted) = promoted.split_first().expect("parallel slices");
    let has_comment = key_has_comment(table, segment);
    if let Some(Item::Table(child)) = table.get_mut(segment) {
        recompute_promoted_ancestors(child, rest, rest_promoted);
        if was_promoted {
            let all_subtables = !child.is_empty()
                && child
                    .iter()
                    .all(|(_, item)| matches!(item, Item::Table(_) | Item::ArrayOfTables(_)));
            child.set_implicit(all_subtables && !has_comment && !table_has_comment(child));
        }
    }
}

fn is_integer(number: &serde_json::Number) -> bool {
    // JSON number syntax is already validated. Keep integers out of the
    // floating-point conversion, including values larger than u64.
    !number.as_str().contains(['.', 'e', 'E'])
}

fn validate_toml_value(value: &Value) -> Result<(), ()> {
    match value {
        Value::String(_) | Value::Bool(_) => Ok(()),
        Value::Number(number) if is_integer(number) => Ok(()),
        Value::Number(number) => number
            .as_f64()
            .filter(|value| value.is_finite())
            .map(|_| ())
            .ok_or(()),
        Value::Array(items) => items.iter().try_for_each(validate_toml_value),
        Value::Object(map) => map.values().try_for_each(validate_toml_value),
        Value::Null => Err(()),
    }
}

fn validate_ancestor_path(mut table: &Table, ancestors: &[&str]) -> Result<(), ()> {
    for (index, &segment) in ancestors.iter().enumerate() {
        match table.get(segment) {
            None => return Ok(()),
            Some(Item::Table(child)) => table = child,
            Some(Item::Value(TomlValue::InlineTable(inline))) => {
                let mut current = inline;
                for &rest in &ancestors[index + 1..] {
                    match current.get(rest) {
                        None => return Ok(()),
                        Some(TomlValue::InlineTable(next)) => current = next,
                        Some(_) => return Err(()),
                    }
                }
                return Ok(());
            }
            Some(_) => return Err(()),
        }
    }
    Ok(())
}

fn ensure_standard_table<'a>(table: &'a mut Table, key: &str) -> Result<(&'a mut Table, bool), ()> {
    let mut was_promoted = false;
    if !table.contains_key(key) {
        let mut child = Table::new();
        child.set_implicit(true);
        table.insert(key, Item::Table(child));
    } else if matches!(table.get(key), Some(Item::Value(TomlValue::InlineTable(_)))) {
        let Some(Item::Value(TomlValue::InlineTable(inline))) = table.get(key) else {
            unreachable!()
        };
        let mut promoted = inline.clone().into_table();
        if let Some(suffix) = inline.decor().suffix() {
            promoted.decor_mut().set_suffix(suffix.clone());
        }
        promoted.set_dotted(false);
        promoted.set_implicit(false);
        if let Some(slot) = table.get_mut(key) {
            *slot = Item::Table(promoted);
        }
        normalize_key_decor(table, key, true);
        was_promoted = true;
    } else if let Some(Item::Table(child)) = table.get_mut(key)
        && child.is_dotted()
    {
        child.set_dotted(false);
    }
    match table.get_mut(key) {
        Some(Item::Table(child)) => Ok((child, was_promoted)),
        _ => Err(()),
    }
}

fn key_has_comment(table: &Table, key: &str) -> bool {
    table
        .key(key)
        .and_then(|k| k.leaf_decor().prefix())
        .and_then(|raw| raw.as_str())
        .is_some_and(|prefix| prefix.contains('#'))
}

fn table_has_comment(table: &Table) -> bool {
    [table.decor().prefix(), table.decor().suffix()]
        .into_iter()
        .flatten()
        .filter_map(|raw| raw.as_str())
        .any(|text| text.contains('#'))
}

fn normalize_key_decor(table: &mut Table, key: &str, is_section: bool) {
    if let Some(mut key_mut) = table.key_mut(key) {
        key_mut
            .leaf_decor_mut()
            .set_suffix(if is_section { "" } else { " " });
    }
}

fn merge_json_into_table(
    table: &mut Table,
    object: &Map<String, Value>,
    is_root: bool,
    context: &mut LargeIntegerContext,
) -> Result<(), ()> {
    let stale: Vec<String> = table
        .iter()
        .map(|(key, _)| key.to_owned())
        .filter(|key| !object.contains_key(key))
        .collect();
    for key in stale {
        table.remove(&key);
    }

    // Update existing keys in their current order to keep operator layout and comments.
    let existing: Vec<String> = table.iter().map(|(key, _)| key.to_owned()).collect();
    for key in existing {
        if let Some(value) = object.get(&key) {
            update_table_entry(table, &key, value, !is_root, context)?;
        }
    }

    // Insert new scalar/array keys before new sub-tables/arrays-of-tables for clean TOML layout.
    for (key, value) in object {
        if !table.contains_key(key) && !renders_as_section(value) {
            table.insert(key, json_to_toml_item(value, context)?);
        }
    }
    for (key, value) in object {
        if !table.contains_key(key) && renders_as_section(value) {
            table.insert(key, json_to_toml_item(value, context)?);
        }
    }

    if !is_root {
        // A dotted table emptied of children would emit nothing at all in TOML;
        // promote it to an explicit empty `[section]` header instead.
        if table.is_dotted() && table.is_empty() {
            table.set_dotted(false);
            table.set_implicit(false);
        }
        if table.is_implicit() {
            let has_direct_entries = table
                .iter()
                .any(|(_, item)| !matches!(item, Item::Table(_) | Item::ArrayOfTables(_)));
            if table.is_empty() || has_direct_entries {
                table.set_implicit(false);
            }
        }
    }
    Ok(())
}

fn update_table_entry(
    table: &mut Table,
    key: &str,
    value: &Value,
    keep_compact_inline: bool,
    context: &mut LargeIntegerContext,
) -> Result<(), ()> {
    let has_comment = key_has_comment(table, key);
    let mut fix_key_decor: Option<bool> = None;
    let mut move_prefix_to_first_aot = false;
    let mut section_prefix = None;
    match (table.get_mut(key), value) {
        (Some(Item::Table(existing)), Value::Object(object)) => {
            if !keep_compact_inline && existing.is_dotted() {
                existing.set_dotted(false);
            }
            merge_json_into_table(existing, object, false, context)?;
        }
        (Some(Item::Value(TomlValue::InlineTable(existing))), Value::Object(object))
            if keep_compact_inline && !existing.is_dotted() && is_compact_leaf_object(object) =>
        {
            merge_json_into_inline_table(existing, object, context)?;
        }
        (Some(slot @ Item::Value(TomlValue::InlineTable(_))), Value::Object(object)) => {
            let Item::Value(TomlValue::InlineTable(existing)) = slot else {
                unreachable!()
            };
            let mut promoted = existing.clone().into_table();
            if let Some(suffix) = existing.decor().suffix() {
                promoted.decor_mut().set_suffix(suffix.clone());
            }
            promoted.set_dotted(false);
            promoted.set_implicit(false);
            merge_json_into_table(&mut promoted, object, false, context)?;
            let all_subtables = !promoted.is_empty()
                && promoted
                    .iter()
                    .all(|(_, item)| matches!(item, Item::Table(_) | Item::ArrayOfTables(_)));
            // Keep explicit header if the key carried a leading comment so it is not dropped.
            promoted.set_implicit(all_subtables && !has_comment && !table_has_comment(&promoted));
            *slot = Item::Table(promoted);
            fix_key_decor = Some(true);
        }
        (Some(Item::ArrayOfTables(existing)), Value::Array(items)) if is_table_array(items) => {
            merge_json_into_aot(existing, items, context)?;
        }
        (Some(Item::Value(existing)), value) if !renders_as_section(value) => {
            update_toml_value(existing, value, context)?;
        }
        (Some(slot), value) => {
            let was_section = matches!(slot, Item::Table(_) | Item::ArrayOfTables(_));
            let decor = match &*slot {
                Item::Table(table) => Some(table.decor().clone()),
                Item::ArrayOfTables(tables) => tables.get(0).map(|table| table.decor().clone()),
                Item::Value(value) => Some(value.decor().clone()),
                Item::None => None,
            };
            let mut new_item = json_to_toml_item(value, context)?;
            let now_section = matches!(new_item, Item::Table(_) | Item::ArrayOfTables(_));
            move_prefix_to_first_aot = !was_section && matches!(new_item, Item::ArrayOfTables(_));
            if let Some(decor) = decor {
                if was_section && !now_section {
                    // A header's leading comment belongs before the key, not after `=`.
                    section_prefix = decor
                        .prefix()
                        .and_then(|raw| raw.as_str())
                        .map(str::to_owned);
                }
                let target = match &mut new_item {
                    Item::Value(value) => Some(value.decor_mut()),
                    Item::Table(table) => {
                        if was_section {
                            table.set_implicit(false);
                        }
                        Some(table.decor_mut())
                    }
                    Item::ArrayOfTables(tables) => tables.get_mut(0).map(Table::decor_mut),
                    Item::None => None,
                };
                if let Some(target) = target {
                    if was_section && now_section {
                        *target = decor;
                    } else if let Some(suffix) = decor.suffix() {
                        target.set_suffix(suffix.clone());
                    }
                }
            }
            *slot = new_item;
            if was_section != now_section {
                fix_key_decor = Some(now_section);
            }
        }
        (None, value) => {
            table.insert(key, json_to_toml_item(value, context)?);
        }
    }
    if let Some(prefix) = section_prefix
        && let Some(mut key_mut) = table.key_mut(key)
    {
        let current = key_mut
            .leaf_decor()
            .prefix()
            .and_then(|raw| raw.as_str())
            .unwrap_or("");
        let prefix = format!("{current}{prefix}");
        key_mut.leaf_decor_mut().set_prefix(prefix);
    }
    if move_prefix_to_first_aot {
        let moved_prefix = table.key_mut(key).and_then(|mut key_mut| {
            let prefix = key_mut
                .leaf_decor()
                .prefix()
                .and_then(|raw| raw.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            if prefix.is_some() {
                key_mut.leaf_decor_mut().set_prefix("");
            }
            prefix
        });
        if let (Some(prefix), Some(Item::ArrayOfTables(aot))) = (moved_prefix, table.get_mut(key))
            && let Some(first) = aot.get_mut(0)
        {
            first.decor_mut().set_prefix(prefix);
        }
    }
    if let Some(is_section) = fix_key_decor {
        normalize_key_decor(table, key, is_section);
    }
    Ok(())
}

fn update_toml_value(
    existing: &mut TomlValue,
    value: &Value,
    context: &mut LargeIntegerContext,
) -> Result<(), ()> {
    match (existing, value) {
        (TomlValue::Array(array), Value::Array(items)) => {
            while array.len() > items.len() {
                array.remove(array.len() - 1);
            }
            for (index, item) in items.iter().enumerate() {
                if let Some(existing) = array.get_mut(index) {
                    update_toml_value(existing, item, context)?;
                } else {
                    array.push(json_to_toml_value(item, context)?);
                }
            }
        }
        (TomlValue::InlineTable(table), Value::Object(object)) => {
            merge_json_into_inline_table(table, object, context)?;
        }
        (existing, value) => {
            let mut replacement = json_to_toml_value(value, context)?;
            *replacement.decor_mut() = existing.decor().clone();
            *existing = replacement;
        }
    }
    Ok(())
}

fn merge_json_into_aot(
    existing: &mut ArrayOfTables,
    items: &[Value],
    context: &mut LargeIntegerContext,
) -> Result<(), ()> {
    while existing.len() > items.len() {
        existing.remove(existing.len() - 1);
    }
    for (index, item) in items.iter().enumerate() {
        let object = item.as_object().ok_or(())?;
        if let Some(table) = existing.get_mut(index) {
            table.set_dotted(false);
            table.set_implicit(false);
            merge_json_into_table(table, object, false, context)?;
            table.set_implicit(false);
        } else {
            existing.push(json_object_to_table(object, false, context)?);
        }
    }
    Ok(())
}

fn merge_json_into_inline_table(
    table: &mut InlineTable,
    object: &Map<String, Value>,
    context: &mut LargeIntegerContext,
) -> Result<(), ()> {
    let stale: Vec<String> = table
        .iter()
        .map(|(key, _)| key.to_owned())
        .filter(|key| !object.contains_key(key))
        .collect();
    for key in stale {
        table.remove(&key);
    }
    let existing: Vec<String> = table.iter().map(|(key, _)| key.to_owned()).collect();
    for key in existing {
        if let Some(value) = object.get(&key)
            && let Some(old) = table.get_mut(&key)
        {
            update_toml_value(old, value, context)?;
        }
    }
    for (key, value) in object {
        if !table.contains_key(key) {
            table.insert(key.clone(), json_to_toml_value(value, context)?);
        }
    }
    table.fmt();
    let count = table.len();
    for (index, (_, value)) in table.iter_mut().enumerate() {
        value.decor_mut().set_prefix(" ");
        value
            .decor_mut()
            .set_suffix(if index + 1 == count { " " } else { "" });
    }
    Ok(())
}

fn renders_as_section(value: &Value) -> bool {
    match value {
        Value::Object(_) => true,
        Value::Array(items) => is_table_array(items),
        _ => false,
    }
}

fn is_table_array(items: &[Value]) -> bool {
    !items.is_empty() && items.iter().all(Value::is_object)
}

fn is_compact_leaf_object(object: &Map<String, Value>) -> bool {
    !object.is_empty()
        && object.values().all(|value| match value {
            Value::String(_) | Value::Bool(_) | Value::Number(_) => true,
            Value::Array(items) => items
                .iter()
                .all(|item| matches!(item, Value::String(_) | Value::Bool(_) | Value::Number(_))),
            Value::Object(_) | Value::Null => false,
        })
}

fn json_to_toml_item(value: &Value, context: &mut LargeIntegerContext) -> Result<Item, ()> {
    match value {
        Value::Object(object) => Ok(Item::Table(json_object_to_table(object, true, context)?)),
        Value::Array(items) if is_table_array(items) => {
            Ok(Item::ArrayOfTables(json_array_to_aot(items, context)?))
        }
        _ => Ok(Item::Value(json_to_toml_value(value, context)?)),
    }
}

fn json_object_to_table(
    object: &Map<String, Value>,
    allow_implicit: bool,
    context: &mut LargeIntegerContext,
) -> Result<Table, ()> {
    let mut table = Table::new();
    let mut has_direct_entries = false;
    for (key, value) in object {
        if !renders_as_section(value) {
            has_direct_entries = true;
            table.insert(key, json_to_toml_item(value, context)?);
        }
    }
    for (key, value) in object {
        if renders_as_section(value) {
            table.insert(key, json_to_toml_item(value, context)?);
        }
    }
    // Pure container tables (non-empty and containing only sub-tables) stay implicit so
    // `[jobs.nightly]` renders without an empty `[jobs]` header above it. Empty objects
    // stay explicit so `{}` is not silently dropped.
    table.set_implicit(allow_implicit && !object.is_empty() && !has_direct_entries);
    Ok(table)
}

fn json_array_to_aot(
    items: &[Value],
    context: &mut LargeIntegerContext,
) -> Result<ArrayOfTables, ()> {
    let mut tables = ArrayOfTables::new();
    for item in items {
        let object = item.as_object().ok_or(())?;
        tables.push(json_object_to_table(object, false, context)?);
    }
    Ok(tables)
}

fn json_to_toml_value(value: &Value, context: &mut LargeIntegerContext) -> Result<TomlValue, ()> {
    Ok(match value {
        Value::String(value) => TomlValue::from(value.clone()),
        Value::Bool(value) => TomlValue::from(*value),
        Value::Number(value) if value.is_i64() => TomlValue::from(value.as_i64().ok_or(())?),
        Value::Number(value) if is_integer(value) => {
            large_integer_marker_value(context, &value.to_string())
        }
        Value::Number(value) => {
            TomlValue::from(value.as_f64().filter(|value| value.is_finite()).ok_or(())?)
        }
        Value::Array(values) => {
            let mut array = Array::new();
            for value in values {
                array.push(json_to_toml_value(value, context)?);
            }
            TomlValue::Array(array)
        }
        Value::Object(values) => {
            let mut table = InlineTable::new();
            for (key, value) in values {
                table.insert(key.clone(), json_to_toml_value(value, context)?);
            }
            TomlValue::InlineTable(table)
        }
        Value::Null => return Err(()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Format, Policy};
    use serde_json::json;

    #[test]
    fn merge_json_into_document_preserves_comments_blank_lines_and_section_tables() {
        let original = r#"# Operator header comment
version = "2.0"
# Global request budget
budget = 12000 # operator cap

# Host rules section
[hosts]
"*" = { egress = "allow", unknown_creds = "prompt", rate = 600 }
# OpenAI API access
"api.openai.com" = { allow = ["openai:*"] }

# Baseline permission block
[[permissions]]
# Explain default allow
action = "network:request"
resource = "*"
effect = "allow"
"#;
        let (mut document, mut context) = crate::policy::parse_toml_for_edit(original).unwrap();
        let updated = json!({
            "version": "2.0",
            "budget": 9000,
            "hosts": {
                "*": { "egress": "allow", "unknown_creds": "prompt", "rate": 600 },
                "api.openai.com": { "allow": ["openai:*"], "rate": 300 },
                "api.anthropic.com": { "allow": ["anthropic:*"] }
            },
            "permissions": [
                { "action": "network:request", "resource": "api.openai.com", "effect": "allow" }
            ]
        });

        merge_json_into_document(&mut document, &updated, &mut context).unwrap();
        let rendered = document.to_string();

        assert!(rendered.contains("# Operator header comment"), "{rendered}");
        assert!(rendered.contains("# Global request budget"), "{rendered}");
        assert!(
            rendered.contains("budget = 9000 # operator cap"),
            "{rendered}"
        );
        assert!(
            rendered.contains("# Host rules section\n[hosts]"),
            "{rendered}"
        );
        assert!(rendered.contains("# OpenAI API access"), "{rendered}");
        assert!(
            rendered.contains("# Baseline permission block\n[[permissions]]"),
            "{rendered}"
        );
        assert!(rendered.contains("# Explain default allow"), "{rendered}");
        assert!(
            !rendered.contains("hosts = {"),
            "hosts flattened into inline table:\n{rendered}"
        );
        assert!(
            !rendered.contains("permissions = ["),
            "permissions flattened into inline array:\n{rendered}"
        );
        // Existing compact leaf row stays compact; new subsection renders as standard table.
        assert!(
            rendered.contains(r#""api.openai.com" = { allow = ["openai:*"], rate = 300 }"#),
            "{rendered}"
        );
        assert!(
            rendered.contains("[hosts.\"api.anthropic.com\"]"),
            "{rendered}"
        );

        assert!(rendered.find("[hosts]").unwrap() < rendered.find("[[permissions]]").unwrap());

        // Round-trip through native policy parser (4 compiled host rules + 1 explicit permission).
        let parsed = Policy::parse(&rendered, Format::Toml).unwrap();
        assert_eq!(parsed.baseline_permissions_count(), Some(5));
    }

    #[test]
    fn merge_json_into_document_upgrades_flattened_top_level_inline_tables_without_stale_decor() {
        let legacy = r#"# Kept header
version = "2.0"
budget = 100
# Host comment
hosts = { "old.example" = { egress = "allow" } }

# Baseline permissions
permissions = []
"#;
        let (mut document, mut context) = crate::policy::parse_toml_for_edit(legacy).unwrap();
        let updated = json!({
            "version": "2.0",
            "hosts": {
                "fresh.example": { "egress": "allow", "rate": 60 }
            },
            "permissions": [
                { "action": "network:request", "resource": "fresh.example", "effect": "allow" },
                { "action": "network:request", "resource": "second.example", "effect": "allow" }
            ]
        });
        merge_json_into_document(&mut document, &updated, &mut context).unwrap();
        let rendered = document.to_string();

        assert!(rendered.contains("# Kept header"), "{rendered}");
        assert!(rendered.contains("# Host comment"), "{rendered}");
        assert_eq!(
            rendered.matches("# Baseline permissions").count(),
            1,
            "comment duplicated across [[permissions]] headers:\n{rendered}"
        );
        assert!(
            rendered.contains("# Baseline permissions\n[[permissions]]"),
            "comment not attached cleanly to first [[permissions]]:\n{rendered}"
        );
        assert!(
            !rendered.contains("budget"),
            "stale key should be removed:\n{rendered}"
        );
        assert!(
            !rendered.contains("old.example"),
            "stale host should be removed:\n{rendered}"
        );
        assert!(
            !rendered.contains("hosts = {"),
            "top-level hosts must not stay inline:\n{rendered}"
        );
        assert!(
            !rendered.contains("[hosts ]"),
            "stale key decor whitespace:\n{rendered}"
        );
        assert!(
            !rendered.contains("[[permissions ]]"),
            "stale key decor whitespace:\n{rendered}"
        );
        assert!(rendered.contains("[hosts.\"fresh.example\"]"), "{rendered}");
        assert_eq!(rendered.matches("[[permissions]]").count(), 2, "{rendered}");
        Policy::parse(&rendered, Format::Toml).unwrap();
    }

    #[test]
    fn set_json_table_entry_upgrades_flat_inline_tables_and_preserves_comments() {
        // Real pre-PR-2 shapes for jobs, lifecycle, and route_challenges are flat objects
        // (scalars + scalar arrays only). Updating them must still upgrade to [section.key].
        let legacy = r#"# Operator policy
version = "2.0"

[jobs]
nightly = { spec = "/etc/safeyolo/jobs/nightly.toml", paused = false, results = [] }

# Agent comment
[agents.worker]
agent_id = "agt-123"
lifecycle = { paused = false, schedule = "0 9 * * *" }

[route_challenges]
exports = { generation = 1, revision = "old", checks = ["export_guard"] }
"#;
        let (mut document, mut context) = crate::policy::parse_toml_for_edit(legacy).unwrap();

        set_json_table_entry(
            &mut document,
            &["jobs", "nightly"],
            &json!({
                "spec": "/etc/safeyolo/jobs/nightly.toml",
                "paused": true,
                "results": []
            }),
            &mut context,
        )
        .unwrap();
        set_json_table_entry(
            &mut document,
            &["agents", "worker", "lifecycle"],
            &json!({
                "paused": true,
                "schedule": "0 9 * * *"
            }),
            &mut context,
        )
        .unwrap();
        set_json_table_entry(
            &mut document,
            &["route_challenges", "exports"],
            &json!({
                "generation": 2,
                "revision": "new",
                "checks": ["export_guard"]
            }),
            &mut context,
        )
        .unwrap();

        let rendered = document.to_string();
        assert!(rendered.contains("# Operator policy"), "{rendered}");
        assert!(
            rendered.contains("# Agent comment\n[agents.worker]"),
            "{rendered}"
        );
        assert!(rendered.contains("[jobs.nightly]"), "{rendered}");
        assert!(rendered.contains("[agents.worker.lifecycle]"), "{rendered}");
        assert!(
            rendered.contains("[route_challenges.exports]"),
            "{rendered}"
        );
        assert!(!rendered.contains("nightly = {"), "{rendered}");
        assert!(!rendered.contains("lifecycle = {"), "{rendered}");
        assert!(!rendered.contains("exports = {"), "{rendered}");
        assert!(!rendered.contains("[jobs.nightly ]"), "{rendered}");
        assert!(
            !rendered.contains("[agents.worker.lifecycle ]"),
            "{rendered}"
        );
        assert!(
            !rendered.contains("[route_challenges.exports ]"),
            "{rendered}"
        );
    }

    #[test]
    fn set_json_table_entry_promotes_inline_ancestor_tables_cleanly_without_empty_parent_header() {
        let legacy = r#"agents = { worker = { agent_id = "agt-123" } }
"#;
        let (mut document, mut context) = crate::policy::parse_toml_for_edit(legacy).unwrap();
        set_json_table_entry(
            &mut document,
            &["agents", "worker", "lifecycle"],
            &json!({ "paused": true }),
            &mut context,
        )
        .unwrap();
        let rendered = document.to_string();
        assert!(
            !rendered.contains("[agents]"),
            "spurious empty parent header:\n{rendered}"
        );
        assert!(
            !rendered.contains("[agents ]"),
            "stale decor parent header:\n{rendered}"
        );
        assert!(
            !rendered.contains("[agents.worker ]"),
            "stale decor header:\n{rendered}"
        );
        assert!(rendered.contains("[agents.worker]"), "{rendered}");
        assert!(rendered.contains(r#"agent_id = "agt-123""#), "{rendered}");
        assert!(rendered.contains("[agents.worker.lifecycle]"), "{rendered}");
        assert!(rendered.contains("paused = true"), "{rendered}");
    }

    #[test]
    fn promoted_container_keeps_its_trailing_operator_comment() {
        let original = "agents = { worker = { agent_id = 'agt-123' } } # Agent explanation\n";
        let expected =
            json!({"agents":{"worker":{"agent_id":"agt-123","lifecycle":{"paused":true}}}});
        for replace_document in [false, true] {
            let (mut document, mut context) = crate::policy::parse_toml_for_edit(original).unwrap();
            if replace_document {
                merge_json_into_document(&mut document, &expected, &mut context).unwrap();
            } else {
                set_json_table_entry(
                    &mut document,
                    &["agents", "worker", "lifecycle"],
                    &json!({"paused":true}),
                    &mut context,
                )
                .unwrap();
            }
            let rendered = document.to_string();
            assert_eq!(
                rendered.matches("# Agent explanation").count(),
                1,
                "{rendered}"
            );
            assert_eq!(
                crate::policy::parse_toml_document(&rendered).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn dotted_table_emptied_to_empty_object_and_table_to_scalar_transitions_keep_valid_formatting()
    {
        let dotted = "[hosts]\n\"api.openai.com\".rate = 600\n\n[foo]\nbar = 1\n";
        let (mut document, mut context) = crate::policy::parse_toml_for_edit(dotted).unwrap();
        merge_json_into_document(
            &mut document,
            &json!({
                "hosts": { "api.openai.com": {} },
                "foo": []
            }),
            &mut context,
        )
        .unwrap();
        let rendered = document.to_string();
        assert!(
            rendered.contains("[hosts.\"api.openai.com\"]"),
            "{rendered}"
        );
        assert!(rendered.contains("foo = []"), "{rendered}");
        assert!(
            !rendered.contains("foo= []"),
            "missing space before =:\n{rendered}"
        );
        let reparsed = crate::policy::parse_toml_document(&rendered).unwrap();
        assert_eq!(reparsed["hosts"]["api.openai.com"], json!({}));
        assert_eq!(reparsed["foo"], json!([]));
    }

    #[test]
    fn integer_updates_round_trip_without_a_signed_or_unsigned_range_limit() {
        let (mut document, mut context) = crate::policy::parse_toml_for_edit("").unwrap();
        let updated: Value = serde_json::from_str(
            r#"{"min": -9223372036854775808, "max": 9223372036854775807,
                "unsigned": 18446744073709551615, "bigger": 18446744073709551616,
                "negative": -9223372036854775809, "ratio": 1.5,
                "nested": [[9223372036854775808, {"n": 18446744073709551616}]],
                "tables": [{"n": 18446744073709551616}]}"#,
        )
        .unwrap();
        merge_json_into_document(&mut document, &updated, &mut context).unwrap();
        let rendered = crate::policy::restore_large_toml_integers(&document.to_string(), &context);
        assert_eq!(
            crate::policy::parse_toml_document(&rendered).unwrap(),
            updated
        );

        // A second replacement must update registered integers, not restore old values.
        let (mut document, mut context) = crate::policy::parse_toml_for_edit(&rendered).unwrap();
        let updated = serde_json::from_str(r#"{"bigger": 18446744073709551617}"#).unwrap();
        merge_json_into_document(&mut document, &updated, &mut context).unwrap();
        let rendered = crate::policy::restore_large_toml_integers(&document.to_string(), &context);
        assert_eq!(
            crate::policy::parse_toml_document(&rendered).unwrap(),
            updated
        );
    }

    #[test]
    fn array_comments_survive_emptying_and_repopulating_tables_and_nested_values() {
        let original = concat!(
            "values = [\n  # Matrix row\n  [1, { n = 2 }], # Keep row note\n]\n",
            "\n# Permission explanation\n[[permissions]] # Permission header note\n",
            "action = 'network:request'\nresource = '*'\neffect = 'allow'\n",
        );
        let (mut document, mut context) = crate::policy::parse_toml_for_edit(original).unwrap();
        for permissions in [
            json!([]),
            json!([{"action":"network:request", "resource":"example.test", "effect":"allow"}]),
        ] {
            let updated = json!({"values": [[3, {"n": 4}]], "permissions": permissions});
            merge_json_into_document(&mut document, &updated, &mut context).unwrap();
            let rendered =
                crate::policy::restore_large_toml_integers(&document.to_string(), &context);
            assert_eq!(
                crate::policy::parse_toml_document(&rendered).unwrap(),
                updated,
                "{rendered}"
            );
            for comment in [
                "# Matrix row",
                "# Keep row note",
                "# Permission explanation",
                "# Permission header note",
            ] {
                assert_eq!(rendered.matches(comment).count(), 1, "{rendered}");
            }
        }
    }

    #[test]
    fn preserves_empty_objects_empty_arrays_large_integers_and_atomicity_on_error() {
        let original = "big = 18446744073709551616\nempty_list = []\n";
        let (mut document, mut context) = crate::policy::parse_toml_for_edit(original).unwrap();
        set_json_table_entry(
            &mut document,
            &["jobs", "nightly"],
            &json!({ "paused": false }),
            &mut context,
        )
        .unwrap();
        let rendered = crate::policy::restore_large_toml_integers(&document.to_string(), &context);
        assert!(
            rendered.contains("big = 18446744073709551616"),
            "{rendered}"
        );
        assert!(rendered.contains("[jobs.nightly]"), "{rendered}");

        let mut doc2 = DocumentMut::new();
        merge_json_into_document(
            &mut doc2,
            &json!({
                "empty_section": {},
                "empty_list": []
            }),
            &mut context,
        )
        .unwrap();
        let rendered2 = doc2.to_string();
        assert!(rendered2.contains("[empty_section]"), "{rendered2}");
        assert!(rendered2.contains("empty_list = []"), "{rendered2}");

        // Failed calls must leave the existing DocumentMut completely untouched.
        assert!(merge_json_into_document(&mut doc2, &json!([1, 2]), &mut context).is_err());
        assert_eq!(doc2.to_string(), rendered2);
        assert!(
            merge_json_into_document(&mut doc2, &json!({ "bad": null }), &mut context).is_err()
        );
        assert_eq!(doc2.to_string(), rendered2);
        assert!(set_json_table_entry(&mut doc2, &[], &json!({}), &mut context).is_err());
        assert_eq!(doc2.to_string(), rendered2);
        assert!(
            set_json_table_entry(
                &mut doc2,
                &["empty_list", "child"],
                &json!({}),
                &mut context
            )
            .is_err()
        );
        assert_eq!(doc2.to_string(), rendered2);
        let overflow = serde_json::from_str(r#"{"bad": [1e9999]}"#).unwrap();
        assert!(merge_json_into_document(&mut doc2, &overflow, &mut context).is_err());
        assert_eq!(doc2.to_string(), rendered2);
        assert!(
            set_json_table_entry(&mut doc2, &["new", "entry"], &overflow, &mut context).is_err()
        );
        assert_eq!(doc2.to_string(), rendered2);
    }

    #[test]
    fn formatted_policy_retains_native_strict_load_guarantees() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("policy.toml");

        // Round-trip formatted document via strict native loader.
        let (mut document, mut context) =
            crate::policy::parse_toml_for_edit("# Header\nversion = \"2.0\"\n").unwrap();
        merge_json_into_document(
            &mut document,
            &json!({
                "version": "2.0",
                "hosts": { "api.openai.com": { "egress": "allow", "rate": 60 } }
            }),
            &mut context,
        )
        .unwrap();
        std::fs::write(&path, document.to_string()).unwrap();
        assert!(Policy::from_native_path(&path).is_ok());

        // Duplicate keys rejected by native loader
        std::fs::write(
            &path,
            "version = \"2.0\"\n[hosts]\n\"a.example\" = { rate = 1 }\n\"a.example\" = { rate = 2 }\n",
        )
        .unwrap();
        assert!(Policy::from_native_path(&path).is_err());

        // Unsupported legacy top-level field rejected with migration hint by native loader
        std::fs::write(&path, "version = \"2.0\"\n[credentials]\nfoo = \"bar\"\n").unwrap();
        let err = Policy::from_native_path(&path).unwrap_err().to_string();
        assert!(
            err.contains("unsupported field 'credentials'"),
            "unexpected error: {err}"
        );

        // Unknown field inside typed subsection rejected via deny_unknown_fields
        std::fs::write(
            &path,
            "version = \"2.0\"\n[jobs.nightly]\ntypo_field = 123\n",
        )
        .unwrap();
        let err = Policy::from_native_path(&path).unwrap_err().to_string();
        assert!(err.contains("typo_field"), "unexpected error: {err}");

        // Invalid permission action/effect rejected by native loader
        std::fs::write(
            &path,
            "version = \"2.0\"\n[[permissions]]\naction = \"network:request\"\nresource = \"*\"\neffect = \"bogus\"\n",
        )
        .unwrap();
        assert!(Policy::from_native_path(&path).is_err());

        // Strict expiry parser rejects malformed timestamps
        assert!(crate::policy::parse_expiry("not-a-timestamp").is_none());
    }
}
