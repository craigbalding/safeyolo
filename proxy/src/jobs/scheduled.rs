//! Host-owned adopted jobs on the lifecycle's native JetStream schedule path.
use super::{JobSpec, Outcome};
use crate::host_lifecycle::scheduled::broker;
use crate::{Error, RuntimeState, coord_rooms, host_platform};
use async_nats::jetstream::{AckKind, consumer, stream};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::StreamExt;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
use tokio::task::{JoinHandle, JoinSet};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[doc(hidden)]
pub struct Configuration {
    spec: PathBuf,
    schedule: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    timezone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    window_seconds: Option<u64>,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    results: Vec<Destination>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Destination {
    #[serde(skip_serializing_if = "Option::is_none")]
    room: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<PathBuf>,
    #[serde(default)]
    when: When,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum When {
    #[default]
    Always,
    Failure,
}

#[doc(hidden)]
pub fn configuration(value: &Value) -> Result<Configuration, Error> {
    let config: Configuration = serde_json::from_value(value.clone())?;
    crate::host_lifecycle::scheduled::validate_schedule(
        &config.schedule,
        config.timezone.as_deref(),
    )?;
    if config.spec.as_os_str().is_empty()
        || config.window_seconds == Some(0)
        || config
            .window_seconds
            .is_some_and(|s| s > i64::MAX as u64 / 1000)
    {
        return Err(
            "job schedule needs a spec path and a positive window within the host clock".into(),
        );
    }
    for destination in &config.results {
        if destination.room.is_some() == destination.file.is_some()
            || destination.room.as_ref().is_some_and(|s| s.is_empty())
            || destination
                .file
                .as_ref()
                .is_some_and(|p| p.as_os_str().is_empty())
        {
            return Err(
                "each job result destination needs exactly one nonempty room or file".into(),
            );
        }
    }
    Ok(config)
}

#[doc(hidden)]
pub fn configurations(policy: &Path) -> Result<BTreeMap<String, Configuration>, Error> {
    let source = std::fs::read_to_string(policy)?;
    let document = crate::policy::parse_toml_with_timestamps(&source)?.0;
    document
        .get("jobs")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(name, value)| Ok((name.clone(), configuration(value)?)))
        .collect()
}

#[doc(hidden)]
pub fn adopted(policy: &Path, config: &Configuration) -> Result<(JobSpec, String), Error> {
    let path = policy
        .parent()
        .ok_or("job policy has no parent")?
        .join(&config.spec);
    let bytes = std::fs::read(&path)?;
    let mut spec: JobSpec = serde_json::from_slice(&bytes)?;
    spec.resolve_artifacts(path.parent().ok_or("job spec has no parent")?);
    spec.validate()?;
    let revision = crate::policy::checks::content_digest(&serde_json::to_vec(
        &json!({"configuration":config,"spec":spec}),
    )?);
    Ok((spec, revision))
}

#[doc(hidden)]
pub fn subject(name: &str) -> String {
    format!(
        "SY_LIFECYCLE.job.schedule.{}",
        crate::policy::checks::content_digest(name.as_bytes())
    )
}

fn target(name: &str) -> String {
    format!(
        "SY_LIFECYCLE.job.event.{}",
        crate::policy::checks::content_digest(name.as_bytes())
    )
}

#[doc(hidden)]
pub fn now() -> i64 {
    (crate::circuit_runtime::now() * 1000.0) as i64
}

#[doc(hidden)]
pub fn load(conn: &Connection, name: &str) -> Result<Value, Error> {
    let value: Option<String> = conn
        .query_row(
            "SELECT document_json FROM coord_job_schedules WHERE name=?1",
            [name],
            |r| r.get(0),
        )
        .optional()?;
    Ok(value
        .map(|s| serde_json::from_str(&s))
        .transpose()?
        .unwrap_or_else(|| json!({"name":name})))
}

fn save(conn: &Connection, name: &str, value: &Value) -> Result<(), Error> {
    conn.execute("INSERT INTO coord_job_schedules(name,document_json) VALUES(?1,?2) ON CONFLICT(name) DO UPDATE SET document_json=excluded.document_json",
        params![name, value.to_string()])?;
    Ok(())
}

fn save_run(conn: &Connection, run: &Value) -> Result<(), Error> {
    conn.execute("INSERT INTO coord_job_runs(name,sequence,document_json) VALUES(?1,?2,?3) ON CONFLICT(name,sequence) DO UPDATE SET document_json=excluded.document_json",
        params![run["name"].as_str(), run["occurrence"]["sequence"].as_u64().map(|s| s.to_string()), run.to_string()])?;
    Ok(())
}

#[doc(hidden)]
pub async fn reconcile(
    root: &Path,
    policy: &Path,
    configs: &BTreeMap<String, Configuration>,
) -> Result<(), Error> {
    let mut conn = coord_rooms::open(root)?;
    let names = conn
        .prepare("SELECT name FROM coord_job_schedules")?
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    if configs.is_empty() && names.is_empty() {
        return Ok(());
    }
    let stream = broker::stream(root).await?;
    for name in names {
        if !configs.contains_key(&name) {
            stream.purge().filter(subject(&name)).await?;
        }
    }
    let mut errors = Vec::new();
    for (name, config) in configs {
        let receipt = load(&conn, name)?;
        let result = reconcile_job(root, policy, &stream, name, config, &receipt).await;
        let status = match &result {
            Ok(revision) => {
                json!({"state":if config.paused {"paused"} else {"adopted"},"configuration_revision":revision})
            }
            Err(error) => json!({"state":"unavailable","error":error.to_string()}),
        };
        if receipt["schedule_status"] != status {
            // Claims can update the observation while the broker answers.
            // Merge into the current row under the writer lock.
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let mut current = load(&tx, name)?;
            if current["schedule_status"] != status {
                current["schedule_status"] = status;
                save(&tx, name, &current)?;
            }
            tx.commit()?;
        }
        if let Err(error) = result {
            errors.push(format!("{name}: {error}"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; ").into())
    }
}

async fn reconcile_job(
    root: &Path,
    policy: &Path,
    stream: &stream::Stream,
    name: &str,
    config: &Configuration,
    receipt: &Value,
) -> Result<String, Error> {
    let (_, revision) = adopted(policy, config)?;
    let subject = subject(name);
    if config.paused
        || (receipt["schedule_observation"]["configuration_revision"] == revision
            && receipt["schedule_observation"]["next"] == "purge")
    {
        stream.purge().filter(subject).await?;
        return Ok(revision);
    }
    let event = json!({"name":name,"configuration_revision":revision});
    let body = serde_json::to_vec(&event)?;
    match stream.get_last_raw_message_by_subject(&subject).await {
        Ok(message) if message.payload.as_ref() == body => return Ok(revision),
        Ok(_) => {}
        Err(error) if error.kind() == stream::LastRawMessageErrorKind::NoMessageFound => {}
        Err(error) => return Err(error.into()),
    }
    // NATS removes exhausted one-shot sources before the consumer saves its receipt.
    match stream.get_last_raw_message_by_subject(&target(name)).await {
        Ok(message)
            if message.payload.as_ref() == body
                && message.headers.get("Nats-Scheduler").map(|h| h.as_str())
                    == Some(subject.as_str())
                && message
                    .headers
                    .get("Nats-Schedule-Next")
                    .map(|h| h.as_str())
                    == Some("purge") =>
        {
            return Ok(revision);
        }
        Ok(_) => {}
        Err(error) if error.kind() == stream::LastRawMessageErrorKind::NoMessageFound => {}
        Err(error) => return Err(error.into()),
    }
    broker::publish(
        root,
        subject,
        target(name),
        &config.schedule,
        config.timezone.as_deref(),
        &event,
    )
    .await?;
    Ok(revision)
}

#[derive(Default)]
#[doc(hidden)]
pub struct Follow {
    #[doc(hidden)]
    pub task: Option<JoinHandle<Result<(), Error>>>,
    last_error: Option<String>,
}

impl Drop for Follow {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

impl Follow {
    #[doc(hidden)]
    pub async fn poll(&mut self, runtime: RuntimeState) -> Result<(), Error> {
        let config = crate::operator_actions::config_path(&runtime)?;
        let root = config
            .parent()
            .ok_or("job configuration has no instance root")?
            .to_owned();
        host_platform::in_config(config.clone(), async {
            // DOC: docs/scheduled-jobs.md
            let active = crate::active_policy(&runtime)?;
            let policy = active
                .source_path()
                .ok_or("job policy path unavailable")?
                .to_owned();
            let jobs = active.scheduled_jobs()?;
            if jobs.is_empty() && !coord_rooms::directory(&root)?.join("v0.db").try_exists()? {
                return Ok(());
            }
            if jobs.is_empty()
                && !coord_rooms::open(&root)?.query_row(
                    "SELECT EXISTS(SELECT 1 FROM coord_job_schedules)",
                    [],
                    |r| r.get::<_, bool>(0),
                )?
            {
                return Ok(());
            }
            if self.task.as_ref().is_some_and(|task| task.is_finished()) {
                self.task.take().unwrap().await??;
            }
            if self.task.is_none() {
                self.task = Some(tokio::spawn(host_platform::in_config(
                    config,
                    run(root.clone(), runtime),
                )));
            }
            match reconcile(&root, &policy, &jobs).await {
                Ok(()) => {
                    self.last_error = None;
                    Ok(())
                }
                Err(error) => {
                    let message = error.to_string();
                    if self.last_error.as_ref() == Some(&message) {
                        return Ok(());
                    }
                    self.last_error = Some(message);
                    Err(error)
                }
            }
        })
        .await
    }
}

/// Claim the broker occurrence before any external effect. A lost executor is
/// retained as interrupted; neither broker redelivery nor restart repeats it.
#[doc(hidden)]
pub fn claim(
    root: &Path,
    name: &str,
    config: &Configuration,
    revision: &str,
    occurrence: &Value,
) -> Result<bool, Error> {
    let mut conn = coord_rooms::open(root)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let mut state = load(&tx, name)?;
    let sequence = occurrence["sequence"]
        .as_u64()
        .ok_or("job occurrence sequence missing")?;
    if sequence <= state["last_sequence"].as_u64().unwrap_or(0) {
        return Ok(false);
    }
    state["last_sequence"] = json!(sequence);
    state["schedule_observation"] = occurrence.clone();
    let expired = config.window_seconds.is_some_and(|seconds| {
        now().saturating_sub(occurrence["at"].as_i64().unwrap_or(0)) >= (seconds * 1000) as i64
    });
    if config.paused || occurrence["configuration_revision"] != revision || expired {
        state["last_skipped"] = json!({"occurrence":occurrence,"reason":if config.paused {"paused"} else if expired {"past_window"} else {"stale_configuration"}});
        save(&tx, name, &state)?;
        tx.commit()?;
        return Ok(false);
    }
    let run = json!({"name":name,"occurrence":occurrence,"state":"running","started_at":now(),"deliveries":[]});
    save_run(&tx, &run)?;
    state["last_run_sequence"] = json!(sequence);
    save(&tx, name, &state)?;
    tx.commit()?;
    Ok(true)
}

fn finish(root: &Path, run: &Value) -> Result<(), Error> {
    save_run(&coord_rooms::open(root)?, run)
}

#[doc(hidden)]
pub fn interrupted(root: &Path) -> Result<(), Error> {
    let conn = coord_rooms::open(root)?;
    let runs = conn.prepare("SELECT document_json FROM coord_job_runs WHERE json_extract(document_json,'$.state')='running'")?
        .query_map([], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
    for encoded in runs {
        let mut run: Value = serde_json::from_str(&encoded)?;
        run["state"] = json!("interrupted");
        run["ended_at"] = json!(now());
        run["observation_error"] = json!(
            "Host executor interrupted; the job or a delivery may have completed. No automatic replay was made. Inspect this retained occurrence and its destinations."
        );
        finish(root, &run)?;
    }
    Ok(())
}

async fn run(root: PathBuf, runtime: RuntimeState) -> Result<(), Error> {
    interrupted(&root)?;
    let stream = broker::stream(&root).await?;
    let consumer = stream
        .get_or_create_consumer(
            "host_jobs",
            consumer::pull::Config {
                durable_name: Some("host_jobs".into()),
                filter_subject: "SY_LIFECYCLE.job.event.>".into(),
                ack_policy: consumer::AckPolicy::Explicit,
                ..Default::default()
            },
        )
        .await?;
    let mut messages = consumer.messages().await?;
    let mut jobs = JoinSet::new();
    loop {
        tokio::select! {
            message = messages.next() => {
                let message = message.ok_or("job schedule consumer ended")??;
                let info = message.info()?;
                let event: Value = serde_json::from_slice(&message.payload)?;
                let name = event["name"].as_str().ok_or("job schedule name missing")?;
                let headers = message.headers.as_ref();
                if headers.and_then(|h| h.get("Nats-Scheduler")).map(|v| v.as_str()) != Some(subject(name).as_str()) {
                    message.ack_with(AckKind::Term).await.map_err(|e| e.to_string())?;
                    continue;
                }
                let occurrence = json!({"sequence":info.stream_sequence,
                    "at":i64::try_from(info.published.unix_timestamp_nanos()/1_000_000)?,
                    "configuration_revision":event["configuration_revision"],
                    "next":headers.and_then(|h| h.get("Nats-Schedule-Next")).map(|s| s.as_str())});
                let name = name.to_owned();
                let root = root.clone();
                let runtime = runtime.clone();
                jobs.spawn(host_platform::in_config(host_platform::config_path(), async move {
                    if let Err(error) = execute(&root, &runtime, &name, occurrence).await {
                        eprintln!("Scheduled job {name}: {error}");
                    }
                    message.ack().await.map_err(|e| -> Error { e.to_string().into() })
                }));
            }
            result = jobs.join_next(), if !jobs.is_empty() => { result.ok_or("scheduled job task disappeared")???; }
        }
    }
}

#[doc(hidden)]
pub async fn execute(
    root: &Path,
    runtime: &RuntimeState,
    name: &str,
    occurrence: Value,
) -> Result<(), Error> {
    let (config, spec) = {
        let active = crate::active_policy(runtime)?;
        let path = active.source_path().ok_or("job policy path unavailable")?;
        let Some(config) = active.scheduled_jobs()?.remove(name) else {
            return Ok(());
        };
        let (spec, revision) = adopted(path, &config)?;
        if !claim(root, name, &config, &revision, &occurrence)? {
            return Ok(());
        }
        (config, spec)
    };
    let mut run = json!({"name":name,"occurrence":occurrence,"state":"running","started_at":now(),"deliveries":[]});
    let result = super::run(&host_platform::config_path(), &spec, None).await;
    let failed = result.as_ref().map_or(true, |r| {
        r.outcome != Some(Outcome::Exit { code: 0 }) || r.observation_error.is_some()
    });
    let mut output = Vec::new();
    match result {
        Ok(result) => {
            output.extend(STANDARD.decode(&result.stdout.retained_base64)?);
            output.extend(STANDARD.decode(&result.stderr.retained_base64)?);
            output.truncate(spec.retain_bytes);
            run["result"] = serde_json::to_value(&result)?;
        }
        Err(error) => run["observation_error"] = json!(error.to_string()),
    }
    run["failed"] = json!(failed);
    run["ended_at"] = json!(now());
    // Persist the complete job evidence before delivering to optional destinations.
    finish(root, &run)?;
    let coord = runtime
        .read()
        .map_err(|_| -> Error { "runtime read lock poisoned".into() })?
        .coord
        .clone();
    deliver(root, &*coord, name, &config, &mut run, &output, failed).await?;
    run["state"] = json!("completed");
    finish(root, &run)
}

#[doc(hidden)]
pub async fn deliver(
    root: &Path,
    coord: &dyn crate::coord_support::CoordRuntimePort,
    name: &str,
    config: &Configuration,
    run: &mut Value,
    output: &[u8],
    failed: bool,
) -> Result<(), Error> {
    let policy = crate::host_agents::policy_path()?;
    let directory = policy.parent().ok_or("job policy has no parent")?;
    for destination in &config.results {
        let mut delivery = json!({"destination":destination,"state":"skipped"});
        if destination.when == When::Always || failed {
            delivery["state"] = json!("attempting");
            delivery["attempted_at"] = json!(now());
            run["deliveries"].as_array_mut().unwrap().push(delivery);
            finish(root, run)?;
            let effect: Result<Value, Error> = if let Some(file) = &destination.file {
                let file = directory.join(file);
                write_output(&file, output).map(|()| json!({"path":file,"bytes":output.len()}))
            } else {
                let body = format!(
                    "Scheduled job {name}\nOccurrence: {}\nOutcome: {}\nExit status: {}\nObservation error: {}\nRetained output prefix:\n{}",
                    run["occurrence"],
                    if failed { "failure" } else { "success" },
                    run["result"]["outcome"],
                    run["observation_error"]
                        .as_str()
                        .or(run["result"]["observation_error"].as_str())
                        .unwrap_or("none"),
                    String::from_utf8_lossy(&output[..output.len().min(2048)])
                );
                coord
                    .send_job_result(
                        &host_platform::config_path(),
                        destination.room.as_deref().unwrap(),
                        name,
                        &body,
                    )
                    .await
                    .map_err(|e| -> Error { Box::new(e) })
            };
            delivery = run["deliveries"].as_array_mut().unwrap().pop().unwrap();
            match effect {
                Ok(receipt) => {
                    delivery["state"] = json!("delivered");
                    delivery["receipt"] = receipt;
                }
                Err(error) => {
                    delivery["state"] = json!(if error
                        .downcast_ref::<crate::coord_support::JobDeliveryError>()
                        .is_some_and(|e| e.unknown)
                    {
                        "unknown"
                    } else {
                        "failed"
                    });
                    delivery["error"] = json!(error.to_string());
                }
            }
        }
        run["deliveries"].as_array_mut().unwrap().push(delivery);
        finish(root, run)?;
    }
    Ok(())
}

#[doc(hidden)]
pub fn status(root: &Path, name: &str, config: &Configuration) -> Result<Value, Error> {
    coord_rooms::bootstrap(root)?;
    let conn = coord_rooms::open(root)?;
    let receipt = load(&conn, name)?;
    let run: Option<String> = conn
        .query_row(
            "SELECT document_json FROM coord_job_runs WHERE name=?1 AND sequence=?2",
            params![
                name,
                receipt["last_run_sequence"].as_u64().map(|s| s.to_string())
            ],
            |r| r.get(0),
        )
        .optional()?;
    let current = crate::host_agents::policy_path().and_then(|policy| adopted(&policy, config));
    let observation = &receipt["schedule_observation"];
    let observed_current = current
        .as_ref()
        .is_ok_and(|(_, revision)| observation["configuration_revision"] == *revision);
    let next = if config.paused {
        json!({"state":"paused"})
    } else if observed_current && observation["next"] == "purge" {
        json!({"state":"no_further_occurrence","source":"Nats-Schedule-Next"})
    } else if observed_current
        && observation["next"]
            .as_str()
            .and_then(|s| {
                time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok()
            })
            .is_some_and(|at| at.unix_timestamp_nanos() / 1_000_000 > i128::from(now()))
    {
        json!({"state":"observed","at":observation["next"],"source":"Nats-Schedule-Next","observed_at":observation["at"]})
    } else {
        json!({"state":"unknown","reason":"Native NATS has not advertised a current next occurrence."})
    };
    let schedule_status = match current {
        Ok((_, revision)) if receipt["schedule_status"]["configuration_revision"] == revision => {
            receipt["schedule_status"].clone()
        }
        Err(error) => json!({"state":"unavailable","error":error.to_string()}),
        _ if receipt["schedule_status"]["state"] == "unavailable" => {
            receipt["schedule_status"].clone()
        }
        _ => {
            json!({"state":"pending","reason":"The running proxy has not adopted the saved configuration."})
        }
    };
    Ok(
        json!({"name":name,"saved_configuration":config,"schedule_status":schedule_status,
        "next_occurrence":next,"last_run":run.map(|s| serde_json::from_str::<Value>(&s)).transpose()?,
        "last_skipped":receipt["last_skipped"],"automatic_execution":"The running proxy and its managed NATS are required."}),
    )
}

fn write_output(path: &Path, output: &[u8]) -> Result<(), Error> {
    let parent = path
        .parent()
        .ok_or("job output file has no parent directory")?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary
        .as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    temporary.write_all(output)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path)?;
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

#[doc(hidden)]
pub async fn command(config_path: &Path, args: &[String]) -> Result<i32, Error> {
    let (name, operation, file) = match args {
        [operation, name, file] if operation == "configure" => {
            (name, operation.as_str(), Some(file))
        }
        [operation, name] if matches!(operation.as_str(), "status" | "pause" | "resume") => {
            (name, operation.as_str(), None)
        }
        _ => return Err(super::HELP.into()),
    };
    host_platform::in_config(config_path.to_owned(), async {
        let root = host_platform::config_dir();
        let path = crate::host_agents::policy_path()?;
        let result = if operation == "status" {
            status(&root, name, configurations(&path)?.get(name).ok_or("job schedule not found; use job schedule configure NAME FILE.json")?)?
        } else {
            let _lock = crate::approvals::lock_policy(&path)?;
            let config = if let Some(file) = file {
                let config = configuration(&serde_json::from_slice(&std::fs::read(file)?)?)?;
                adopted(&path, &config)?;
                config
            } else {
                let mut config = configurations(&path)?.remove(name).ok_or("job schedule not found")?;
                config.paused = operation == "pause";
                config
            };
            let (mut document, mut context) =
                crate::policy::parse_toml_for_edit(&std::fs::read_to_string(&path)?)?;
            let json = serde_json::to_value(&config)?;
            crate::policy::toml_format::set_json_table_entry(&mut document, &["jobs", name], &json, &mut context)
                .map_err(|()| "job schedule cannot be represented in TOML")?;
            let rendered =
                crate::policy::restore_large_toml_integers(&document.to_string(), &context);
            crate::policy::Policy::from_native_path(&path)?.reload_native_source(&rendered, &path)?;
            crate::coord_supervisor::atomic_write(&path, rendered.as_bytes(), 0o600)?;
            json!({"name":name,"saved_configuration":config,"activation":"Saved. The running proxy reconciles native NATS schedules; status reports adoption or validation errors. Pause disables future runs. Active jobs retain their captured limits."})
        };
        if crate::operator_output::json_requested() {
            crate::operator_output::json(&result)?;
        } else {
            use crate::{cli_spec, operator_output::{field, text}};
            let observed = if operation == "status" { result.clone() } else { status(&root, name, &serde_json::from_value(result["saved_configuration"].clone())?)? };
            let state = observed["schedule_status"]["state"].as_str().unwrap_or("unknown");
            if operation == "pause" && state == "paused" {
                println!("{}", cli_spec::template("job", "schedule_paused", &[("name", name)]));
            } else if operation == "pause" {
                println!("{}", cli_spec::template("job", "pause_pending", &[("name", name), ("state", state)]));
            } else {
                println!("{}", cli_spec::template("job", if state == "adopted" { "schedule" } else { "schedule_pending" }, &[("name", name), ("state", state), ("next", &text(observed["next_occurrence"].get("at").unwrap_or(&observed["next_occurrence"]["state"])))]));
            }
            field("Schedule unavailable", &observed["schedule_status"]["error"]);
            let run = &observed["last_run"];
            if run.is_null() { println!("{}", cli_spec::template("job", "last_run_none", &[])); }
            else {
                let outcome = &run["result"]["outcome"];
                let outcome = match outcome["kind"].as_str() { Some("exit") => format!("exit {}", text(&outcome["code"])), Some("signal") => format!("signal {}", text(&outcome["number"])), Some(value) => value.into(), None => "outcome unknown".into() };
                let deliveries = run["deliveries"].as_array();
                let delivery = if deliveries.is_some_and(|items| !items.is_empty() && items.iter().all(|delivery| delivery["state"] == "delivered")) { "delivered" } else if deliveries.is_none_or(Vec::is_empty) { "not requested" } else { "not fully delivered" };
                println!("{}", cli_spec::template("job", "last_run", &[("state", &text(&run["state"])), ("outcome", &outcome), ("delivery", delivery)]));
                field("Observation error", run.get("observation_error").unwrap_or(&run["result"]["observation_error"]));
                for delivery in deliveries.into_iter().flatten().filter(|delivery| delivery["state"] != "delivered" && delivery["state"] != "skipped") { field("Delivery error", &delivery["error"]); }
            }
        }
        Ok(0)
    }).await
}
