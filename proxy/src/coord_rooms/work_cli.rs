//! Owning-host work reads, creation and explicit claim recovery.
use super::{
    Error, Path, open,
    work::{self, Actor, Mutation},
};
use serde_json::{Value, json};

pub(super) const HELP: &str = crate::cli_spec::usage::COORD_WORK;

pub(super) async fn run(root: &Path, arguments: &[String]) -> Result<Value, Error> {
    let [command, room, rest @ ..] = arguments else {
        return Err(HELP.into());
    };
    let mut positional = Vec::new();
    let mut options = serde_json::Map::new();
    let mut args = rest.iter();
    while let Some(arg) = args.next() {
        if arg.starts_with("--") {
            let value = args.next().ok_or("work option requires a value")?;
            let allowed: &[&str] = match command.as_str() {
                "create" => &[
                    "--external-ref",
                    "--assignee",
                    "--factory",
                    "--operation-id",
                ],
                "import-github" => &["--operation-id"],
                "list" => &["--state", "--after", "--limit"],
                "show" => &["--version", "--applicability"],
                "reviews" | "timeline" => &["--after", "--limit"],
                "request-check" => &[
                    "--subject",
                    "--criterion",
                    "--reviewer",
                    "--independent",
                    "--external-ref",
                    "--operation-id",
                ],
                "raise-challenge" => &[
                    "--subject",
                    "--assertion",
                    "--grounds",
                    "--evidence-refs",
                    "--responder",
                    "--deciders",
                    "--independent",
                    "--external-ref",
                    "--operation-id",
                ],
                "answer-check" => &[
                    "--expected-version",
                    "--expected-generation",
                    "--verdict",
                    "--summary",
                    "--evidence-refs",
                    "--operation-id",
                ],
                "respond-challenge" => &[
                    "--expected-version",
                    "--expected-generation",
                    "--summary",
                    "--evidence-refs",
                    "--correction",
                    "--operation-id",
                ],
                "resolve-challenge" => &[
                    "--expected-version",
                    "--expected-generation",
                    "--expected-response-version",
                    "--decision",
                    "--reason",
                    "--evidence-refs",
                    "--operation-id",
                ],
                "recover-challenge-deciders" => &[
                    "--expected-version",
                    "--expected-generation",
                    "--deciders",
                    "--reason",
                    "--operation-id",
                ],
                "set-requirements" => &[
                    "--expected-version",
                    "--expected-generation",
                    "--expected-requirements-version",
                    "--authorities",
                    "--deciders",
                    "--independent",
                    "--checks",
                    "--challenges",
                    "--reason",
                    "--operation-id",
                ],
                "select-review" => &[
                    "--expected-version",
                    "--expected-generation",
                    "--expected-requirements-version",
                    "--review-kind",
                    "--review",
                    "--replace-work-id",
                    "--reason",
                    "--operation-id",
                ],
                "select-context" => &[
                    "--expected-version",
                    "--expected-generation",
                    "--expected-context-generation",
                    "--record-set",
                    "--set-digest",
                    "--record-id",
                    "--owner",
                    "--clear",
                    "--reason",
                    "--operation-id",
                ],
                "resolve-action" => &[
                    "--expected-version",
                    "--expected-generation",
                    "--obligation-id",
                    "--outcome",
                    "--summary",
                    "--evidence-refs",
                    "--operation-id",
                ],
                "resolve-prerequisite" => &[
                    "--expected-version",
                    "--outcome",
                    "--summary",
                    "--evidence-refs",
                    "--operation-id",
                ],
                "retry-prerequisite" => &[
                    "--expected-version",
                    "--summary",
                    "--evidence-refs",
                    "--operation-id",
                ],
                "decide-acceptance" => &[
                    "--expected-version",
                    "--expected-generation",
                    "--expected-requirements-version",
                    "--expected-target-generation",
                    "--expected-context-generation",
                    "--verdict",
                    "--summary",
                    "--evidence-refs",
                    "--operation-id",
                ],
                "attestations" => &["--after", "--limit"],
                "cancel" => &[
                    "--expected-version",
                    "--expected-generation",
                    "--reason",
                    "--operation-id",
                ],
                "outputs" => &["--after-version", "--limit"],
                "attest" => &[
                    "--target-generation",
                    "--kind",
                    "--verdict",
                    "--summary",
                    "--evidence-refs",
                    "--operation-id",
                ],
                "release" => &[
                    "--expected-version",
                    "--expected-generation",
                    "--operation-id",
                ],
                "complete" => &[
                    "--expected-version",
                    "--expected-generation",
                    "--expected-context-generation",
                    "--short-result",
                    "--operation-id",
                ],
                "continue" => &[
                    "--expected-version",
                    "--expected-generation",
                    "--reason",
                    "--evidence-refs",
                    "--operation-id",
                ],
                "reassign" => &[
                    "--expected-version",
                    "--expected-generation",
                    "--agent-id",
                    "--operation-id",
                ],
                _ => &[],
            };
            if !allowed.contains(&arg.as_str())
                || options.contains_key(arg.trim_start_matches("--").replace('-', "_").as_str())
            {
                return Err("unknown or duplicate work option".into());
            }
            let field = arg.trim_start_matches("--").replace('-', "_");
            let value = if [
                "expected_version",
                "expected_generation",
                "expected_response_version",
                "expected_requirements_version",
                "expected_target_generation",
                "expected_context_generation",
                "version",
                "target_generation",
                "after_version",
                "limit",
            ]
            .contains(&field.as_str())
            {
                json!(
                    value
                        .parse::<i64>()
                        .map_err(|_| "work expectation/limit must be an integer")?
                )
            } else if [
                "assignee",
                "factory",
                "subject",
                "reviewer",
                "review",
                "responder",
                "deciders",
                "correction",
                "evidence_refs",
                "authorities",
                "checks",
                "challenges",
            ]
            .contains(&field.as_str())
            {
                serde_json::from_str(value)?
            } else if field == "independent" || field == "clear" {
                json!(
                    value
                        .parse::<bool>()
                        .map_err(|_| format!("{field} must be true or false"))?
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
    let policy_file = super::read_config(root)?.policy_file;
    let factory_files = policy_file.as_deref().map(|policy| (root, policy));
    let mut conn = open(root)?;
    match (command.as_str(), positional.as_slice()) {
        ("import-github", [url]) => {
            let reference = work::github::Reference::parse(url)?;
            Ok(mutate(
                root,
                factory_files,
                &mut conn,
                room,
                Actor::Operator,
                serde_json::from_value(reference.create())?,
                options.get("operation_id").and_then(Value::as_str),
            )
            .await?)
        }
        ("list", []) => Ok(work::offline(work::list(
            &mut conn,
            room,
            Actor::Operator,
            options.get("after").and_then(Value::as_str).unwrap_or(""),
            options
                .get("limit")
                .map_or(Some(50), Value::as_u64)
                .ok_or("limit must be positive")? as usize,
            options.get("state").and_then(Value::as_str),
        )?)),
        ("show", [id]) if options.get("applicability").is_some() => {
            if options.get("applicability").and_then(Value::as_str) != Some("true")
                || options.contains_key("version")
            {
                return Err(
                    "--applicability true reads current Work and excludes --version".into(),
                );
            }
            Ok(work::assessment::read(
                &mut conn,
                room,
                Actor::Operator,
                id,
            )?)
        }
        ("show", [id]) => match options.get("version").and_then(Value::as_i64) {
            Some(version) => Ok(work::read_at_version(
                &mut conn,
                room,
                Actor::Operator,
                id,
                version,
            )?),
            None => {
                let value = work::read(&mut conn, room, Actor::Operator, id)?;
                if value["factory"].is_object()
                    || value["automatic"].as_array().is_some_and(|a| !a.is_empty())
                {
                    match crate::native_client::admin(
                        &root.join("config.toml"),
                        &format!(
                            "/admin/coord/rooms/{}/work?work_id={}",
                            crate::coord_tools::segment(room),
                            crate::coord_tools::segment(id)
                        ),
                        hyper::Method::GET,
                        Value::Null,
                        std::time::Duration::from_secs(5),
                    )
                    .await
                    {
                        Ok(current) => Ok(current),
                        Err(_) => Ok(work::offline(value)),
                    }
                } else {
                    Ok(value)
                }
            }
        },

        ("reviews", [id]) => Ok(work::reviews::list(
            &mut conn,
            room,
            Actor::Operator,
            id,
            options.get("after").and_then(Value::as_str).unwrap_or(""),
            options
                .get("limit")
                .map_or(Some(50), Value::as_u64)
                .ok_or("limit must be positive")? as usize,
        )?),
        ("attestations", [id]) => Ok(work::attestations::list(
            &mut conn,
            room,
            Actor::Operator,
            id,
            options.get("after").and_then(Value::as_str).unwrap_or(""),
            options
                .get("limit")
                .map_or(Some(50), Value::as_u64)
                .ok_or("limit must be positive")? as usize,
        )?),
        ("outputs", [id]) => Ok(work::outputs::list(
            &mut conn,
            room,
            Actor::Operator,
            id,
            options
                .get("after_version")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            options
                .get("limit")
                .map_or(Some(50), Value::as_u64)
                .ok_or("limit must be positive")? as usize,
        )?),
        ("prerequisite", [id]) => Ok(work::automatic::prerequisite::read(
            &conn,
            room,
            Actor::Operator,
            id,
        )?),
        ("resolve-prerequisite" | "retry-prerequisite", [id]) => {
            let operation = options.remove("operation_id");
            options.insert("action".into(), json!(command.replace('-', "_")));
            options.insert("invocation_id".into(), json!(id));
            Ok(mutate(
                root,
                factory_files,
                &mut conn,
                room,
                Actor::Operator,
                serde_json::from_value(Value::Object(options))?,
                operation.as_ref().and_then(Value::as_str),
            )
            .await?)
        }
        ("create", [title]) => {
            let operation = options.remove("operation_id");
            Ok(mutate(
                root,
                factory_files,
                &mut conn,
                room,
                Actor::Operator,
                Mutation::Create {
                    task_context: None,
                    factory: options
                        .get("factory")
                        .cloned()
                        .map(serde_json::from_value)
                        .transpose()?,
                    assignee: options
                        .get("assignee")
                        .cloned()
                        .map(serde_json::from_value)
                        .transpose()?,
                    title: (*title).into(),
                    external_ref: options
                        .get("external_ref")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                },
                operation.as_ref().and_then(Value::as_str),
            )
            .await?)
        }
        ("request-check" | "raise-challenge", []) => {
            let operation = options.remove("operation_id");
            options.insert("action".into(), json!(command.replace('-', "_")));
            Ok(mutate(
                root,
                factory_files,
                &mut conn,
                room,
                Actor::Operator,
                serde_json::from_value(Value::Object(options))?,
                operation.as_ref().and_then(Value::as_str),
            )
            .await?)
        }
        (
            "release"
            | "complete"
            | "continue"
            | "reassign"
            | "cancel"
            | "attest"
            | "answer-check"
            | "respond-challenge"
            | "resolve-challenge"
            | "recover-challenge-deciders"
            | "set-requirements"
            | "select-review"
            | "select-context"
            | "decide-acceptance"
            | "resolve-action",
            [id],
        ) => {
            let operation = options.remove("operation_id");
            if command == "select-context" {
                let file = options.remove("record_set");
                let digest = options.remove("set_digest");
                let owner = options.remove("owner");
                let record_id = options.remove("record_id");
                let clear = options.remove("clear");
                let context = match (file, digest, owner, record_id, clear) {
                    (Some(file), None, Some(owner), Some(id), None) => {
                        let bytes = std::fs::read(file.as_str().ok_or("record-set requires a file path")?)?;
                        serde_json::to_value(work::context::Input::from_bytes(
                            owner.as_str().unwrap().into(), id.as_str().unwrap().into(), &bytes,
                        ))?
                    }
                    (None, Some(set), Some(owner), Some(id), None) => json!({"reference":{"owner":owner,"set":set,"id":id}}),
                    (None, None, None, None, Some(Value::Bool(true))) => Value::Null,
                    _ => return Err("select-context requires --record-set FILE or --set-digest DIGEST, with --owner and --record-id, or --clear true".into()),
                };
                options.insert("context".into(), context);
            }
            options.insert("action".into(), json!(command.replace('-', "_")));
            options.insert("work_id".into(), json!(id));
            let mutation: Mutation = serde_json::from_value(Value::Object(options))?;
            Ok(mutate(
                root,
                factory_files,
                &mut conn,
                room,
                Actor::Operator,
                mutation,
                operation.as_ref().and_then(Value::as_str),
            )
            .await?)
        }
        _ => Err(HELP.into()),
    }
}

async fn mutate(
    root: &Path,
    files: Option<(&Path, &Path)>,
    conn: &mut rusqlite::Connection,
    room: &str,
    actor: Actor<'_>,
    mutation: Mutation,
    operation: Option<&str>,
) -> Result<Value, Error> {
    let task_root = root.to_owned();
    let task_room = room.to_owned();
    let task_files = files.map(|(root, policy)| (root.to_owned(), policy.to_owned()));
    let task_input = serde_json::to_value(&mutation)?;
    let requires_runtime = tokio::task::spawn_blocking(move || {
        let conn = open(&task_root)?;
        let mutation = serde_json::from_value(task_input)?;
        Ok::<_, Error>(work::automatic::requires_runtime(
            task_files
                .as_ref()
                .map(|(root, policy)| (root.as_path(), policy.as_path())),
            &conn,
            &task_room,
            &mutation,
        )?)
    })
    .await??;
    if !requires_runtime {
        return Ok(work::mutate(files, conn, room, actor, mutation, operation)?);
    }
    let mut body = serde_json::to_value(mutation)?;
    if let Some(operation) = operation {
        body["operation_id"] = json!(operation);
    }
    crate::native_client::admin(
        &root.join("config.toml"),
        &format!(
            "/admin/coord/rooms/{}/work",
            crate::coord_tools::segment(room)
        ),
        hyper::Method::POST,
        body,
        std::time::Duration::from_secs(60),
    )
    .await
}
