//! Explicit operator record commands use the same custody and receipt adapter.
use super::{
    Error, Path,
    records::{self, Request},
    work::Actor,
};
use serde_json::{Value, json};

pub(super) fn run(root: &Path, args: &[String]) -> Result<Value, Error> {
    let [command, room, rest @ ..] = args else {
        return Err("use coord records --help".into());
    };
    let mut positional = Vec::new();
    let mut options = serde_json::Map::new();
    let mut args = rest.iter();
    while let Some(arg) = args.next() {
        if let Some(key) = arg.strip_prefix("--") {
            let value = args.next().ok_or("record option requires a value")?;
            if options
                .insert(key.replace('-', "_"), json!(value))
                .is_some()
            {
                return Err("duplicate record option".into());
            }
        } else {
            positional.push(arg.as_str());
        }
    }
    let operation = || {
        options
            .get("operation_id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string())
    };
    let read =
        |file: &str| -> Result<Value, Error> { Ok(serde_json::from_slice(&std::fs::read(file)?)?) };
    let request = match (command.as_str(), positional.as_slice()) {
        ("retain", [file]) => {
            use base64::Engine;
            Request::Retain {
                record_set_base64: base64::engine::general_purpose::STANDARD
                    .encode(std::fs::read(file)?),
                operation_id: operation(),
            }
        }
        ("import", [file]) => Request::Import {
            export: serde_json::from_value(read(file)?)?,
            operation_id: operation(),
        },
        ("show", [owner, set]) => Request::ReadSet {
            owner: (*owner).into(),
            set: (*set).into(),
        },
        ("record", [owner, set, id]) => Request::ReadRecord {
            reference: safeyolo_records::RecordRef {
                owner: (*owner).into(),
                set: (*set).into(),
                id: (*id).into(),
            },
        },
        ("receipt", [receipt]) => Request::ReadReceipt {
            receipt_id: (*receipt).into(),
        },
        ("operation", [operation]) => Request::ReadOperation {
            operation_id: (*operation).into(),
        },
        ("list", []) => {
            let mut query = safeyolo_records::Query::default();
            if let Some(value) = options.get("kind").and_then(Value::as_str) {
                query.kind = value.into();
            }
            if let Some(value) = options.get("type").and_then(Value::as_str) {
                query.record_type = Some(value.into());
            }
            if let Some(value) = options.get("relation").and_then(Value::as_str) {
                query.relation = Some(value.into());
            }
            if let Some(value) = options.get("changed_parts").and_then(Value::as_str) {
                query.changed_parts = serde_json::from_str(value)?;
            }
            if let Some(value) = options.get("reference").and_then(Value::as_str) {
                query.reference = Some(serde_json::from_value(read(value)?)?);
            }
            if let Some(value) = options.get("after").and_then(Value::as_str) {
                query.after = value.into();
            }
            if let Some(value) = options.get("limit").and_then(Value::as_str) {
                query.limit = value.parse()?;
            }
            if let Some(value) = options.get("unpublished").and_then(Value::as_str) {
                query.unpublished = value.parse()?;
            }
            Request::Query { query }
        }
        ("export", [file]) => {
            let mut limits = safeyolo_records::ExportOptions::default();
            for (key, value) in [
                ("max_sets", &mut limits.max_sets),
                ("max_bytes", &mut limits.max_bytes),
                ("max_receipts", &mut limits.max_receipts),
            ] {
                if let Some(input) = options.get(key).and_then(Value::as_str) {
                    *value = input.parse()?;
                }
            }
            Request::Export {
                roots: serde_json::from_value(read(file)?)?,
                limits,
            }
        }
        ("rebuild", []) => Request::Rebuild {
            operation_id: operation(),
        },
        _ => return Err("invalid record command; use coord records --help".into()),
    };
    // The CLI spec rejects unknown operands before dispatch. Retain the same
    // check here for direct callers of the owning module.
    let allowed: &[&str] = match command.as_str() {
        "retain" | "import" | "rebuild" => &["operation_id"],
        "list" => &[
            "changed_parts",
            "kind",
            "type",
            "relation",
            "reference",
            "after",
            "limit",
            "unpublished",
        ],
        "export" => &["max_sets", "max_bytes", "max_receipts"],
        _ => &[],
    };
    if options.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("unknown record option".into());
    }
    super::bootstrap(root)?;
    Ok(records::execute(
        &mut super::open(root)?,
        room,
        Actor::Operator,
        request,
    )?)
}
