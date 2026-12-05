//! Host-side signal evidence. Receipt never confers effect authority.
pub mod control_updates;
mod guest_inventory;
mod maintenance;
mod responses;
mod transport;
pub(crate) fn approval_revision(policy: &crate::policy::Policy, action: &Value) -> Option<String> {
    if action["control_update"] == true {
        control_updates::approval_revision(policy, action)
    } else {
        responses::approval_revision(policy, action)
    }
}
pub(crate) fn resolve(
    state: &crate::RuntimeState,
    writer: &crate::audit::Writer,
    id: &str,
    decision: crate::approvals::network_action::Decision,
    reviewer: bool,
) -> crate::approvals::Result<(u16, Value)> {
    if writer
        .approvals()
        .get(id)?
        .is_some_and(|r| r.authority.action["control_update"] == true)
    {
        control_updates::resolve(state, writer, id, decision, reviewer)
    } else {
        responses::resolve(state, writer, id, decision, reviewer)
    }
}
#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/support/controlled_runs.rs"]
mod test_runs;
#[cfg(test)]
mod tests;

use crate::Error;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::Duration,
};
use transport::Source;

pub const HELP: &str = crate::cli_spec::usage::SIGNALS;

fn now() -> u64 {
    time::OffsetDateTime::now_utc().unix_timestamp().max(0) as u64
}
fn name(value: &str) -> Result<(), Error> {
    if value.is_empty()
        || matches!(value, "." | "..")
        || value.len() > 120
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(
            "signal names need 1..120 ASCII letters, digits, dots, underscores or hyphens".into(),
        );
    }
    Ok(())
}
fn digest(value: &impl Serialize) -> String {
    crate::policy::checks::content_digest(
        &serde_json::to_vec(value).expect("serializable signal value"),
    )
}
fn save(path: &Path, value: &impl Serialize) -> Result<(), Error> {
    fs::create_dir_all(
        path.parent()
            .ok_or("signal state has no parent directory")?,
    )?;
    crate::guest_commands::write_json(path, &serde_json::to_value(value)?)
}
fn directory(root: &Path) -> PathBuf {
    root.join("data/signals")
}
fn configuration(root: &Path) -> Result<Configuration, Error> {
    let path = root.join("signals.toml");
    if !path.try_exists()? {
        return Ok(Configuration::default());
    }
    parse(&fs::read_to_string(path).map_err(|_| "cannot read signal configuration")?)
}

pub(crate) fn stage_startup(root: &Path, agent: &str, run: &str) -> Result<(), Error> {
    let rules = responses::startup_rules(root, agent)?;
    save(
        &root
            .join("agents")
            .join(agent)
            .join("config-share/startup-maintenance.json"),
        &json!({"run_id":run,"rules":rules,"allowed":rules.is_empty()}),
    )
}

pub(crate) async fn before_work(root: &Path, agent: &str) -> Result<(), Error> {
    let run = crate::host_runs::read(agent)?.ok_or("startup guest record missing")?;
    let run_id = run["run_id"]
        .as_str()
        .ok_or("startup guest generation missing")?;
    stage_startup(root, agent, run_id)?;
    responses::before_work(root, agent).await?;
    save(
        &root
            .join("agents")
            .join(agent)
            .join("config-share/startup-maintenance.json"),
        &json!({"run_id":run_id,"allowed":true,"verified_at":now()}),
    )
}
fn parse(text: &str) -> Result<Configuration, Error> {
    let value = crate::policy::parse_toml_document(text)
        .map_err(|_| "invalid signal configuration TOML")?;
    let config: Configuration = serde_json::from_value(value)
        .map_err(|_| "invalid signal configuration fields; see docs/signals.md")?;
    for (name_, source) in &config.sources {
        name(name_)?;
        source.validate()?;
    }
    responses::validate(&config)?;
    control_updates::validate(&config)?;
    Ok(config)
}

#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    #[serde(default)]
    sources: BTreeMap<String, Source>,
    #[serde(default)]
    rules: BTreeMap<String, responses::Rule>,
    #[serde(default)]
    control_updates: BTreeMap<String, control_updates::Adoption>,
}

/// A publisher reports evidence, never a command or a selected response.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Update {
    pub source_id: String,
    pub id: String,
    pub revision: u64,
    pub observed_at: u64,
    pub expires_at: u64,
    pub withdrawn: bool,
    pub evidence_refs: Vec<String>,
    pub evidence: Evidence,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Evidence {
    ControlUpdate {
        candidate: Value,
    },
    List {
        body: String,
    },
    Advisory {
        distribution: Option<String>,
        #[serde(deserialize_with = "crate::policy::checks::deserialize_score_value")]
        severity: f64,
        subject: Subject,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Subject {
    Service {
        name: String,
    },
    Destination {
        hostname: String,
    },
    /// Package findings compare the host-selected effective inventory.
    Package {
        name: String,
        distribution: String,
        fixed_version: Option<String>,
    },
}
impl Update {
    fn validate(&self, source: &Source, key: &str, at: u64) -> Result<(), Error> {
        name(&self.id)?;
        if self.source_id != source.source_id
            || self.id != key
            || self.revision == 0
            || self.observed_at > at
            || self.expires_at <= self.observed_at
            || i64::try_from(self.expires_at)
                .ok()
                .and_then(|at| time::OffsetDateTime::from_unix_timestamp(at).ok())
                .is_none()
            || self.evidence_refs.len() > 16
            || self.evidence_refs.iter().any(|r| r.len() > 2048)
        {
            return Err("invalid signal identity, revision, evidence time or references".into());
        }
        if let Evidence::Advisory { severity, .. } = &self.evidence
            && (!severity.is_finite() || !(0.0..=10.0).contains(severity))
        {
            return Err("advisory severity must be 0..10".into());
        }
        if let Evidence::Advisory { subject, .. } = &self.evidence {
            match subject {
                Subject::Service { name } if name.is_empty() || name.len() > 256 => {
                    return Err("advisory service name is invalid".into());
                }
                Subject::Destination { hostname } => {
                    crate::policy::checks::Subject::Hostname {
                        hostname: hostname.clone(),
                    }
                    .normalized()?;
                }
                Subject::Package {
                    name,
                    distribution,
                    fixed_version,
                } => {
                    if name.is_empty()
                        || !name.bytes().all(|b| {
                            b.is_ascii_lowercase()
                                || b.is_ascii_digit()
                                || matches!(b, b'+' | b'-' | b'.')
                        })
                        || distribution.is_empty()
                        || fixed_version
                            .as_deref()
                            .is_some_and(|version| !responses::valid_debian_version(version))
                    {
                        return Err("package evidence needs a package, distribution and a valid Debian fixed version when a fix is available".into());
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
    fn fresh(&self, source: &Source, at: u64) -> bool {
        fresh(self.observed_at, self.expires_at, source, at)
    }
}
fn fresh(observed: u64, expires: u64, source: &Source, at: u64) -> bool {
    at >= observed && at < expires && at - observed < source.max_age_seconds
}
#[derive(Clone, Serialize, Deserialize)]
struct Accepted {
    source_digest: String,
    update: Update,
}
fn accepted_path(root: &Path, source: &str, key: &str) -> PathBuf {
    directory(root)
        .join("accepted")
        .join(source)
        .join(format!("{key}.json"))
}
fn accept(
    root: &Path,
    source_name: &str,
    source: &Source,
    key: &str,
    bytes: &[u8],
) -> Result<bool, Error> {
    if bytes.len() > source.max_bytes {
        return Err("signal exceeds max_bytes".into());
    }
    let update: Update = serde_json::from_slice(bytes).map_err(|_| "malformed signal envelope")?;
    update.validate(source, key, now())?;
    let _lock = crate::approvals::lock_policy(&root.join("policy.toml"))?;
    if configuration(root)?
        .sources
        .get(source_name)
        .is_none_or(|current| digest(current) != digest(source))
    {
        return Err("signal source was changed or removed".into());
    }
    let path = accepted_path(root, source_name, key);
    if !path.try_exists()?
        && path.parent().is_some_and(|dir| dir.is_dir())
        && fs::read_dir(path.parent().expect("accepted directory"))?
            .take(source.max_signals + 1)
            .count()
            >= source.max_signals
    {
        return Err(
            "signal source reached its adopted max_signals limit; prior accepted view retained"
                .into(),
        );
    }
    if let Some(previous) =
        crate::guest_commands::read_state_bounded(&path, source.max_bytes as u64 + 65536)?
    {
        let previous: Accepted = serde_json::from_value(previous)?;
        // Connection, filter and retention edits do not reset the source's
        // revision high-water mark or permit a withdrawn finding to resurrect.
        if previous.update.source_id == update.source_id {
            if update.revision < previous.update.revision {
                return Err("older signal revision".into());
            }
            if update.revision == previous.update.revision {
                if update == previous.update && previous.source_digest == digest(source) {
                    return Ok(false);
                }
                if update != previous.update {
                    return Err("conflicting signal revision".into());
                }
            }
            if update.observed_at < previous.update.observed_at {
                return Err("signal evidence time moved backwards".into());
            }
        }
    }
    // Validate list content before retaining any new revision. Adoption uses the
    // existing complete-snapshot owner and never edits the operator's list effect.
    if let Evidence::List { body } = &update.evidence {
        let list = source
            .list
            .as_deref()
            .ok_or("source has no adopted list target")?;
        crate::policy_feeds::adopt_signal(root, list, &update, body)?;
    } else if source.list.is_some() {
        return Err("list source received an advisory".into());
    }
    let accepted = Accepted {
        source_digest: digest(source),
        update,
    };
    fs::create_dir_all(
        path.parent()
            .ok_or("accepted signal directory unavailable")?,
    )?;
    if matches!(accepted.update.evidence, Evidence::List { .. }) {
        crate::policy_feeds::status_projection::write(
            &path,
            &status_path(root, source_name, &path),
            &accepted,
            || accepted.status_projection(),
        )?;
    } else {
        save(&path, &accepted)?;
    }
    Ok(true)
}
fn health(root: &Path, source: &str, state: &str, error: Option<&str>) -> Result<(), Error> {
    save(
        &directory(root)
            .join("sources")
            .join(format!("{source}.json")),
        &json!({"state":state,"diagnostic":error,"observed_at":now()}),
    )
}

#[derive(Default)]
pub(crate) struct Follow {
    sources: BTreeMap<String, (String, tokio::task::JoinHandle<()>)>,
    response: Option<tokio::task::JoinHandle<Result<u64, Error>>>,
    response_identity: String,
    response_due: u64,
}
impl Follow {
    pub(crate) async fn poll(
        &mut self,
        root: PathBuf,
        runtime: crate::RuntimeState,
        services: Value,
    ) -> Result<(), Error> {
        let config = configuration(&root)?;
        self.sources.retain(|name, (identity, task)| {
            let retain = config
                .sources
                .get(name)
                .is_some_and(|source| &digest(source) == identity)
                && !task.is_finished();
            if !retain {
                task.abort();
            }
            retain
        });
        for (name, source) in &config.sources {
            if !source.follow || self.sources.contains_key(name) {
                continue;
            }
            let (root, name, source) = (root.clone(), name.clone(), source.clone());
            let identity = digest(&source);
            let worker_name = name.clone();
            let task = tokio::spawn(async move {
                loop {
                    if source.follow(&root, &worker_name).await.is_err() {
                        let _ = health(
                            &root,
                            &worker_name,
                            "unavailable",
                            Some(
                                "NATS current-state connection unavailable; retained evidence keeps its original age",
                            ),
                        );
                    }
                    tokio::time::sleep(Duration::from_secs(source.retry_seconds)).await;
                }
            });
            self.sources.insert(name, (identity, task));
        }
        if self
            .response
            .as_ref()
            .is_some_and(|task| !task.is_finished())
        {
            return Ok(());
        }
        if let Some(task) = self.response.take() {
            self.response_due = task.await??;
        }
        let metadata = |path: &Path| {
            fs::metadata(path)
                .and_then(|m| m.modified())
                .ok()
                .map(|time| format!("{time:?}"))
        };
        let source_changes = config
            .sources
            .keys()
            .map(|name| metadata(&directory(&root).join("accepted").join(name)))
            .collect::<Vec<_>>();
        let inventory_changes = config
            .rules
            .values()
            .filter_map(|rule| rule.inventory.as_deref())
            .map(&metadata)
            .collect::<Vec<_>>();
        let assessment_requests = config
            .rules
            .keys()
            .map(|rule| metadata(&guest_inventory::request_path(&root, rule)))
            .collect::<Vec<_>>();
        let (policy_identity, runs) = {
            let current = runtime.read().map_err(|_| "signal runtime unavailable")?;
            (
                current
                    .policy
                    .as_ref()
                    .map(|policy| std::sync::Arc::as_ptr(policy) as usize),
                config
                    .rules
                    .values()
                    .flat_map(|rule| rule.agents.iter())
                    .map(|agent| {
                        (
                            agent,
                            current
                                .policy
                                .as_ref()
                                .and_then(|policy| policy.agent_run(agent)),
                        )
                    })
                    .collect::<Vec<_>>(),
            )
        };
        let identity = digest(&json!([
            digest(&config),
            services,
            source_changes,
            inventory_changes,
            assessment_requests,
            policy_identity,
            runs
        ]));
        if (!config.rules.is_empty() || !config.control_updates.is_empty())
            && (identity != self.response_identity || now() >= self.response_due)
        {
            self.response_identity = identity;
            let host_config = runtime
                .read()
                .map_err(|_| "signal runtime unavailable")?
                .config
                .native_config_path
                .clone()
                .unwrap_or_else(|| root.join("config.toml"));
            self.response = Some(tokio::spawn(async move {
                crate::host_platform::in_config(host_config, async move {
                    let inventory_due = guest_inventory::collect_due(&root, &runtime).await?;
                    let due = responses::reconcile(root.clone(), runtime.clone(), services).await?;
                    let updates_due = control_updates::reconcile(&root, &runtime).await?;
                    Ok(inventory_due.min(due).min(updates_due))
                })
                .await
            }));
        }
        Ok(())
    }
}
impl Drop for Follow {
    fn drop(&mut self) {
        for (_, task) in self.sources.values() {
            task.abort();
        }
        if let Some(task) = &self.response {
            task.abort();
        }
    }
}

pub async fn command(root: &Path, args: &[String]) -> Result<(), Error> {
    let selected_arguments = crate::operator_output::without_json(args);
    let args = selected_arguments.as_slice();
    match args {
        [help] if help == "--help" => println!("{HELP}"),
        [configure, file] if configure == "configure" => {
            use std::io::Write;
            let text = zeroize::Zeroizing::new(fs::read_to_string(file)?);
            let configuration = parse(&text)?;
            responses::validate_targets(root, &configuration)?;
            let mut temp = tempfile::NamedTempFile::new_in(root)?;
            temp.write_all(text.as_bytes())?;
            temp.as_file().sync_all()?;
            let _lock = crate::approvals::lock_policy(&root.join("policy.toml"))?;
            temp.persist(root.join("signals.toml"))?;
            fs::File::open(root)?.sync_all()?;
            if crate::operator_output::json_requested() {
                crate::operator_output::json(&json!({"saved":true,"activation":"pending"}))?;
            } else {
                println!(
                    "{}",
                    crate::cli_spec::template(
                        "signals",
                        if crate::host_commands::proxy_live() {
                            "saved"
                        } else {
                            "saved_stopped"
                        },
                        &[]
                    )
                );
            }
        }
        [show] if show == "status" => show_status(&status(root)?)?,
        [assess, rule] if assess == "assess" => {
            let _lock = crate::approvals::lock_policy(&root.join("policy.toml"))?;
            let config = configuration(root)?;
            let selected = config.rules.get(rule).ok_or("unknown signal rule")?;
            if selected.guest_inventory.is_none() {
                return Err(crate::cli_spec::template(
                    "signals",
                    "invalid_rule",
                    &[("rule", rule)],
                )
                .into());
            }
            let request =
                json!({"request_id":uuid::Uuid::new_v4().to_string(),"requested_at":now()});
            save(&guest_inventory::request_path(root, rule), &request)?;
            let value = json!({"root":root,"rule":rule,"agents":selected.agents,"request":request,
                "status":"requested","next_action":"Read signals status after the running proxy's next control pass. This request does not start stopped agents or establish assessment completion."});
            if crate::operator_output::json_requested() {
                crate::operator_output::json(&value)?;
            } else {
                println!(
                    "{}",
                    crate::cli_spec::template(
                        "signals",
                        "requested",
                        &[
                            ("rule", rule),
                            (
                                "command",
                                &crate::host_lifecycle::current_instance_command()?
                            )
                        ]
                    )
                );
            }
        }
        [sign, bundle, key, output] if sign == "sign-update" => {
            control_updates::sign(Path::new(bundle), Path::new(key), Path::new(output))?;
        }
        [generate, key] if generate == "keygen-update" => control_updates::keygen(Path::new(key))?,
        [publish, source, key, file] if publish == "publish" => {
            let source_name = source.clone();
            let config = configuration(root)?;
            let source = config.sources.get(source).ok_or("unknown source")?;
            let bytes = fs::read(file)?;
            if bytes.len() > source.max_bytes {
                return Err("signal exceeds max_bytes".into());
            }
            let update: Update = serde_json::from_slice(&bytes)?;
            update.validate(source, key, now())?;
            let client = source.connect().await?;
            let kv = async_nats::jetstream::new(client)
                .get_key_value(&source.bucket)
                .await?;
            let previous = kv.entry(key).await?;
            let revision = if let Some(previous) = previous {
                if previous.operation == async_nats::jetstream::kv::Operation::Put {
                    let known: Update = serde_json::from_slice(&previous.value)?;
                    if known == update {
                        previous.revision
                    } else {
                        if known.source_id != update.source_id
                            || known.id != update.id
                            || known.revision >= update.revision
                            || known.observed_at > update.observed_at
                        {
                            return Err("publication conflicts with the current source identity, revision or evidence time".into());
                        }
                        kv.update(key, bytes.into(), previous.revision).await?
                    }
                } else {
                    kv.update(key, bytes.into(), previous.revision).await?
                }
            } else {
                kv.create(key, bytes.into()).await?
            };
            if crate::operator_output::json_requested() {
                crate::operator_output::json(
                    &json!({"publication":"accepted_by_broker","kv_revision":revision,"signal_revision":update.revision,"response":"not_verified"}),
                )?;
            } else {
                println!(
                    "{}",
                    crate::cli_spec::template(
                        "signals",
                        "published",
                        &[("source", &source_name), ("key", key)]
                    )
                );
            }
        }
        _ => return Err("see signals --help".into()),
    }
    Ok(())
}
pub fn status(root: &Path) -> Result<Value, Error> {
    let config = configuration(root)?;
    let mut sources = BTreeMap::new();
    for (name, source) in &config.sources {
        let health = crate::guest_commands::read_state(
            &directory(root).join("sources").join(format!("{name}.json")),
        )?;
        let updates = accepted_status(root, name, source)?;
        sources.insert(name,json!({"source_id":source.source_id,"bucket":source.bucket,"keys":source.keys,"health":health,"accepted":updates}));
    }
    Ok(
        json!({"root":root,"read_at":now(),"response_observations":"recorded at each selection observed_at; reading status does not collect guest state","sources":sources,"responses":responses::status(root,&config)?,"control_updates":control_updates::status_with_configuration(root,&config)?,"automatic":"while the native proxy is running"}),
    )
}
fn status_path(root: &Path, source: &str, path: &Path) -> PathBuf {
    directory(root)
        .join("status")
        .join(source)
        .join(path.file_name().expect("accepted filename"))
}

#[derive(Serialize, Deserialize)]
struct AcceptedStatus {
    source_digest: String,
    observed_at: u64,
    expires_at: u64,
    update: Value,
}
impl Accepted {
    fn status_projection(&self) -> AcceptedStatus {
        let u = &self.update;
        let evidence = match &u.evidence {
            Evidence::List { body } => {
                json!({"kind":"list","body_bytes":body.len(),"body_sha256":crate::policy::checks::content_digest(body.as_bytes())})
            }
            other => json!(other),
        };
        AcceptedStatus {
            source_digest: self.source_digest.clone(),
            observed_at: u.observed_at,
            expires_at: u.expires_at,
            update: json!({"source_id":u.source_id,"id":u.id,"revision":u.revision,"observed_at":u.observed_at,"expires_at":u.expires_at,
                "withdrawn":u.withdrawn,"evidence_refs":u.evidence_refs,"evidence":evidence}),
        }
    }
}
fn accepted_status(root: &Path, name: &str, source: &Source) -> Result<Vec<Value>, Error> {
    let mut updates = vec![];
    let source_digest = digest(source);
    let limit = source.max_bytes as u64 + 65536;
    for path in accepted_paths(root, name)? {
        let view = match crate::policy_feeds::status_projection::read(
            &path,
            &status_path(root, name, &path),
            limit,
        ) {
            Some(view) => view,
            None => read_accepted_file(&path, limit)?.status_projection(),
        };
        if view.source_digest == source_digest {
            updates.push(json!({"evidence":view.update,"fresh":fresh(view.observed_at,view.expires_at,source,now())}));
        }
    }
    Ok(updates)
}
fn accepted_key(
    root: &Path,
    source_name: &str,
    source: &Source,
    key: &str,
) -> Result<Option<Accepted>, Error> {
    name(key)?;
    let path = accepted_path(root, source_name, key);
    let Some(value) =
        crate::guest_commands::read_state_bounded(&path, source.max_bytes as u64 + 65536)?
    else {
        return Ok(None);
    };
    let accepted: Accepted = serde_json::from_value(value)?;
    Ok((accepted.source_digest == digest(source) && accepted.update.id == key).then_some(accepted))
}

fn accepted_paths(root: &Path, name: &str) -> Result<Vec<PathBuf>, Error> {
    let path = directory(root).join("accepted").join(name);
    if !path.try_exists()? {
        return Ok(vec![]);
    }
    let mut paths = Vec::new();
    for entry in fs::read_dir(path)? {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == "json") {
            paths.push(path);
        }
    }
    Ok(paths)
}
fn read_accepted_file(path: &Path, limit: u64) -> Result<Accepted, Error> {
    let value = crate::guest_commands::read_state_bounded(path, limit)?
        .ok_or("accepted signal disappeared")?;
    Ok(serde_json::from_value(value)?)
}
fn read_accepted(root: &Path, name: &str, source: &Source) -> Result<Vec<Accepted>, Error> {
    let mut values = Vec::new();
    let source_digest = digest(source);
    for path in accepted_paths(root, name)? {
        let accepted = read_accepted_file(&path, source.max_bytes as u64 + 65536)?;
        if accepted.source_digest == source_digest {
            values.push(accepted);
        }
    }
    Ok(values)
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Publication {
    pub source: String,
    pub key: String,
}
impl Publication {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        name(&self.source)?;
        name(&self.key)
    }
}
pub(crate) async fn distribute_list(
    root: &Path,
    publication: &Publication,
    snapshot: &crate::policy_feeds::Snapshot,
    feed: &crate::policy_feeds::Source,
) -> Result<(), Error> {
    let config = configuration(root)?;
    let source = config
        .sources
        .get(&publication.source)
        .ok_or("feed publication source is not configured")?;
    let client = source.connect().await?;
    let kv = async_nats::jetstream::new(client)
        .get_key_value(&source.bucket)
        .await?;
    let body = snapshot
        .entries
        .iter()
        .map(|entry| match feed.format {
            crate::policy_feeds::Format::Hosts => format!("0.0.0.0 {entry}\n"),
            _ => format!("{entry}\n"),
        })
        .collect::<String>();
    let observed_at = snapshot
        .provider_observed_at
        .unwrap_or(snapshot.evidence_first_observed_at);
    let previous = kv.entry(&publication.key).await?;
    let known = previous
        .as_ref()
        .filter(|entry| entry.operation == async_nats::jetstream::kv::Operation::Put)
        .map(|entry| serde_json::from_slice::<Update>(&entry.value))
        .transpose()?;
    if let Some(known) = &known {
        if known.source_id != source.source_id || known.id != publication.key {
            return Err("publication key belongs to another source identity".into());
        }
        if known.observed_at > observed_at {
            return Err("publication would replace newer source evidence".into());
        }
        if known.observed_at == observed_at
            && known.evidence == (Evidence::List { body: body.clone() })
            && known.withdrawn == snapshot.withdrawn
        {
            return Ok(());
        }
    }
    let update = Update {
        source_id: source.source_id.clone(),
        id: publication.key.clone(),
        revision: known.as_ref().map_or(1, |u| u.revision.saturating_add(1)),
        observed_at,
        expires_at: snapshot
            .expires_at
            .unwrap_or(observed_at.saturating_add(feed.max_age_seconds)),
        withdrawn: snapshot.withdrawn,
        evidence_refs: vec![format!(
            "policy-feed:{}@{}",
            snapshot.source, snapshot.version
        )],
        evidence: Evidence::List { body },
    };
    update.validate(source, &publication.key, now())?;
    let bytes = serde_json::to_vec(&update)?;
    if bytes.len() > source.max_bytes {
        return Err("distributed list exceeds configured signal max_bytes; select a bounded list or increase the adopted limit within the broker's payload limit".into());
    }
    match previous {
        Some(entry) => {
            kv.update(&publication.key, bytes.into(), entry.revision)
                .await?;
        }
        None => {
            kv.create(&publication.key, bytes.into()).await?;
        }
    }
    Ok(())
}

fn show_status(value: &Value) -> Result<(), Error> {
    if crate::operator_output::json_requested() {
        return crate::operator_output::json(value);
    }
    use crate::{cli_spec, operator_output::table};
    if let Some(sources) = value["sources"].as_object() {
        if sources.is_empty() {
            println!("{}", cli_spec::template("signals", "empty", &[]));
            return Ok(());
        }
        let rows = sources
            .iter()
            .map(|(name, source)| {
                let records = source["accepted"].as_array();
                let at = records
                    .into_iter()
                    .flatten()
                    .filter_map(|record| record["evidence"]["observed_at"].as_u64())
                    .max()
                    .map(|at| {
                        i64::try_from(at)
                            .ok()
                            .and_then(|at| time::OffsetDateTime::from_unix_timestamp(at).ok())
                            .and_then(|at| {
                                at.format(&time::format_description::well_known::Rfc3339)
                                    .ok()
                            })
                            .unwrap_or_else(|| at.to_string())
                    })
                    .unwrap_or_else(|| "unavailable".into());
                let health = cli_spec::template(
                    "signals",
                    if source["health"].is_null() {
                        "health_unknown"
                    } else {
                        "health_recorded"
                    },
                    &[],
                );
                vec![
                    crate::network_guard::sanitize(name),
                    records
                        .map_or_else(|| "unavailable".into(), |records| records.len().to_string()),
                    cli_spec::template(
                        "signals",
                        "source_evidence",
                        &[("at", &at), ("health", &health)],
                    ),
                ]
            })
            .collect::<Vec<_>>();
        table(&["SOURCE", "RECORDS", "EVIDENCE"], &rows);
    }
    for response in value["responses"].as_array().into_iter().flatten() {
        if !response["assessment_request"]["request_id"].is_null() {
            println!(
                "{}",
                cli_spec::template(
                    "signals",
                    if response["assessment_pending"] == true {
                        "request_pending"
                    } else {
                        "request_complete"
                    },
                    &[
                        ("rule", response["rule"].as_str().unwrap_or("unavailable")),
                        (
                            "at",
                            &crate::operator_output::text(
                                &response["recorded_collection"]["observed_at"]
                            )
                        )
                    ]
                )
            );
        }
    }
    Ok(())
}
