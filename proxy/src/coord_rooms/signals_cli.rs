//! Owning-host signal inspection and explicit resolution.
use super::{Error, Path, open, signals, work::Actor};
use serde_json::{Value, json};

pub(super) const HELP: &str = crate::cli_spec::usage::COORD_SIGNAL;

pub(super) fn run(root: &Path, args: &[String]) -> Result<Value, Error> {
    let [command, room, rest @ ..] = args else {
        return Err(HELP.into());
    };
    let mut positional = Vec::new();
    let mut options = serde_json::Map::new();
    let mut refs = Vec::new();
    let mut needs = false;
    let mut args = rest.iter();
    while let Some(arg) = args.next() {
        if arg == "--needs-operator" && command == "list" && !needs {
            needs = true;
            continue;
        }
        if arg.starts_with("--") {
            let allowed: &[&str] = match command.as_str() {
                "create" => &[
                    "--basis",
                    "--work-id",
                    "--ref",
                    "--supersedes",
                    "--expected-revision",
                    "--operation-id",
                ],
                "resolve" => &["--expected-revision", "--operation-id"],
                "show" => &["--revision"],
                "list" => &["--state", "--after", "--limit"],
                _ => &[],
            };
            if !allowed.contains(&arg.as_str()) {
                return Err("unknown signal option".into());
            }
            let value = args.next().ok_or("signal option requires a value")?;
            if arg == "--ref" {
                refs.push(value.clone());
                continue;
            }
            let field = arg.trim_start_matches("--").replace('-', "_");
            if options.contains_key(&field) {
                return Err("duplicate signal option".into());
            }
            let value = if ["revision", "expected_revision", "limit"].contains(&field.as_str()) {
                json!(
                    value
                        .parse::<i64>()
                        .map_err(|_| "signal revision/limit must be an integer")?
                )
            } else {
                json!(value)
            };
            options.insert(field, value);
        } else {
            positional.push(arg.as_str());
        }
    }
    super::bootstrap(root)?;
    let mut conn = open(root)?;
    match (command.as_str(), positional.as_slice()) {
        ("list", []) => Ok(signals::list(
            &mut conn,
            room,
            Actor::Operator,
            options.get("after").and_then(Value::as_str).unwrap_or(""),
            options
                .get("limit")
                .map_or(Some(50), Value::as_u64)
                .ok_or("limit must be positive")? as usize,
            options.get("state").and_then(Value::as_str),
            needs,
        )?),
        ("show", [id]) => Ok(signals::read(
            &mut conn,
            room,
            Actor::Operator,
            id,
            options.get("revision").and_then(Value::as_i64),
        )?),
        ("create", [kind, summary]) => {
            let operation = options.remove("operation_id");
            if let Some(id) = options.remove("supersedes") {
                let expected = options
                    .remove("expected_revision")
                    .ok_or("--supersedes requires --expected-revision")?;
                options.insert(
                    "supersedes".into(),
                    json!({"signal_id":id,"expected_revision":expected}),
                );
            }
            options.insert("action".into(), json!("create"));
            options.insert("kind".into(), json!(kind));
            options.insert("summary".into(), json!(summary));
            options.insert("refs".into(), json!(refs));
            let mutation = serde_json::from_value(Value::Object(options))?;
            Ok(signals::mutate(
                &mut conn,
                room,
                Actor::Operator,
                mutation,
                operation.as_ref().and_then(Value::as_str),
            )?)
        }
        ("resolve", [id]) => {
            let operation = options.remove("operation_id");
            options.insert("action".into(), json!("resolve"));
            options.insert("signal_id".into(), json!(id));
            let mutation = serde_json::from_value(Value::Object(options))?;
            Ok(signals::mutate(
                &mut conn,
                room,
                Actor::Operator,
                mutation,
                operation.as_ref().and_then(Value::as_str),
            )?)
        }
        _ => Err(HELP.into()),
    }
}
