//! Trusted host acquisition for native named lists. The existing proxy control
//! loop drives refresh; this module does not assign policy effects to members.

mod download;
mod parse;
pub(crate) mod status_projection;
#[cfg(test)]
pub(crate) mod tests;

#[cfg(any(test, feature = "runtime-tests"))]
pub use safeyolo_proxy::policy_feeds::test_support;
pub use safeyolo_proxy::policy_feeds::{
    Configuration, Format, List, Metadata, Publication, Scope, Snapshot, Source, Stale, State,
    Unavailable, atomic, checks, configuration, digest, directory, load_list, now,
    parse_configuration, read_configuration, snapshot, snapshot_path, source_name, state, uri,
};

use crate::Error;
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub const HELP: &str = crate::cli_spec::usage::POLICY_FEEDS;

/// The adopted list interpretation belongs in a response preview and approval,
/// without disclosing its private acquisition endpoint.
pub(crate) fn signal_target(root: &Path, name: &str) -> Result<Value, Error> {
    let config = configuration(root)?;
    let source = config
        .sources
        .get(name)
        .ok_or("unknown signal list target")?;
    if !source.distributed {
        return Err("signal target must be an explicitly distributed feed".into());
    }
    let interpretation = json!({"format":source.format,"scope":source.scope,
        "on_stale":source.on_stale,"on_unavailable":source.on_unavailable,
        "max_age_seconds":source.max_age_seconds,"max_bytes":source.max_bytes,
        "min_entries":source.min_entries,"max_entries":source.max_entries,
        "max_change_percent":source.max_change_percent});
    Ok(
        json!({"feed":name,"configuration_digest":digest(&serde_json::to_vec(&interpretation)?),
        "format":source.format,"scope":source.scope,"on_stale":source.on_stale,
        "max_age_seconds":source.max_age_seconds}),
    )
}

fn status_snapshot(
    root: &Path,
    name: &str,
    source: &Source,
) -> Result<Option<Snapshot<usize>>, Error> {
    let dir = directory(root, name);
    let identity = source.identity();
    let summary = status_projection::read(
        &dir.join("accepted.json"),
        &dir.join("accepted.status"),
        source.max_bytes * 4 + 65536,
        |value| {
            let snapshot: Snapshot =
                serde_json::from_value(value).map_err(|_| "invalid accepted feed snapshot")?;
            let cacheable = snapshot.config_identity == identity
                && snapshot.source == name
                && snapshot.entries.len() <= source.max_entries;
            Ok((snapshot.summary(), cacheable))
        },
    )?;
    let Some(summary) = summary else {
        return Ok(None);
    };
    if summary.config_identity != identity {
        return Ok(None);
    }
    if summary.source != name || summary.entries > source.max_entries {
        return Err("feed snapshot does not match its source".into());
    }
    Ok(Some(summary))
}

pub async fn command(root: &Path, args: &[String]) -> Result<(), Error> {
    let selected_arguments = crate::operator_output::without_json(args);
    let args = selected_arguments.as_slice();
    match args {
        [help] if help == "--help" => println!("{HELP}"),
        [example, name] if example == "example" => print!("{}", match name.as_str() {
            "hagezi" => include_str!("../config/policy-feeds/hagezi.toml"),
            "stevenblack" => include_str!("../config/policy-feeds/stevenblack.toml"),
            _ => return Err("choose example hagezi or stevenblack; see docs/policy-feeds.md for source scope and terms".into()),
        }),
        [configure, file] if configure == "configure" => {
            let source = Zeroizing::new(
                fs::read_to_string(file).map_err(|_| "cannot read feed configuration")?,
            );
            parse_configuration(&source)?;
            let mut temp = tempfile::NamedTempFile::new_in(root)?;
            use std::io::Write;
            temp.write_all(source.as_bytes())?;
            temp.as_file().sync_all()?;
            {
                let _lock = crate::approvals::lock_policy(&root.join("policy.toml"))?;
                temp.persist(root.join("policy-feeds.toml"))?;
                fs::File::open(root)?.sync_all()?;
            }
            let result = refresh_due(root, None).await;
            show_status(&status(root)?)?;
            result?;
        }
        [show] if show == "status" => show_status(&status(root)?)?,
        [refresh, name] if refresh == "refresh" => {
            source_name(name)?;
            let result = refresh_due(root, Some(name)).await;
            show_status(&status(root)?)?;
            result?;
        }
        [rollback, name] if rollback == "rollback" => {
            source_name(name)?;
            let config = configuration(root)?;
            let source = config.sources.get(name).ok_or("unknown source")?;
            let dir = directory(root, name);
            let _lock = crate::host_platform::try_lock_host_state(&dir.join("refresh.lock"))?;
            let previous = snapshot(root, name, source, "previous.json")?
                .ok_or("no previous accepted snapshot for this source configuration")?;
            let current = snapshot(root, name, source, "accepted.json")?;
            let mut state = state(root, name, source)?;
            state.etag = None;
            state.last_modified = None;
            state.cache_endpoint = None;
            // Persist before selecting older data: interruption must not leave
            // the newer snapshot's validators attached to the rollback.
            atomic(&dir.join("state.json"), &state)?;
            atomic(&dir.join("accepted.json"), &previous)?;
            if let Some(current) = current {
                atomic(&dir.join("previous.json"), &current)?;
            }
            show_status(&status(root)?)?;
        }
        _ => return Err("see policy feeds --help".into()),
    }
    Ok(())
}

/// Describe the selected source without exposing its private endpoint.
#[doc(hidden)]
pub fn first_use_source(root: &Path, name: &str) -> Result<Value, Error> {
    source_name(name)?;
    let example = match name {
        "hagezi" => Some(include_str!("../config/policy-feeds/hagezi.toml")),
        "stevenblack" => Some(include_str!("../config/policy-feeds/stevenblack.toml")),
        _ => None,
    };
    let bundled = example.map(parse_configuration).transpose()?;
    let current = configuration(root)?;
    let source = current
        .sources
        .get(name)
        .or_else(|| bundled.as_ref().and_then(|config| config.sources.get(name)))
        .ok_or("Configure the selected source with policy feeds configure FILE first.")?;
    let kind = if bundled
        .as_ref()
        .and_then(|config| config.sources.get(name))
        .is_some_and(|expected| expected.identity() == source.identity())
    {
        name
    } else {
        "custom"
    };
    Ok(
        json!({"kind":kind,"format":source.format,"scope":source.scope,"configuration_digest":source.adoption_identity(),
        "on_unavailable":source.on_unavailable,"on_stale":source.on_stale,
        "max_age_seconds":source.max_age_seconds,
        "retained":status(root)?["sources"][name]}),
    )
}

/// Add a bundled source without replacing unrelated private feed definitions.
/// Acquisition and validation remain owned by the normal refresh path.
#[doc(hidden)]
pub async fn prepare_first_use(root: &Path, name: &str, expected: &str) -> Result<Value, Error> {
    source_name(name)?;
    {
        let _lock = crate::approvals::lock_policy(&root.join("policy.toml"))?;
        if first_use_source(root, name)?["configuration_digest"] != expected {
            return Err(crate::cli_spec::template("policy_setup", "source_changed", &[]).into());
        }
        let current = configuration(root)?;
        if !current.sources.contains_key(name) {
            let example = match name {
                "hagezi" => include_str!("../config/policy-feeds/hagezi.toml"),
                "stevenblack" => include_str!("../config/policy-feeds/stevenblack.toml"),
                _ => {
                    return Err(
                        "Configure the selected source with policy feeds configure FILE first."
                            .into(),
                    );
                }
            };
            let path = root.join("policy-feeds.toml");
            let mut source = if path.try_exists()? {
                Zeroizing::new(fs::read_to_string(&path)?)
            } else {
                Zeroizing::new(String::new())
            };
            let (mut document, integers) = crate::policy::parse_toml_for_edit(&source)?;
            if !document.contains_key("sources") {
                document["sources"] = toml_edit::Item::Table(toml_edit::Table::new());
            }
            let example: toml_edit::DocumentMut = example.parse()?;
            let definition = example["sources"][name]
                .as_table()
                .ok_or("bundled source is not a table")?
                .clone()
                .into_inline_table();
            document["sources"]
                .as_table_like_mut()
                .ok_or("sources must be a table")?
                .insert(name, toml_edit::value(definition));
            *source = crate::policy::restore_large_toml_integers(&document.to_string(), &integers);
            parse_configuration(&source)?;
            let mut temp = tempfile::NamedTempFile::new_in(root)?;
            use std::io::Write;
            temp.write_all(source.as_bytes())?;
            temp.as_file().sync_all()?;
            temp.persist(path)?;
            fs::File::open(root)?.sync_all()?;
        }
    }
    // Keep an accepted, still-usable snapshot after a failed refresh, exactly
    // as ordinary policy feeds do. Never call missing or stale data protective.
    let refreshed = refresh_due(root, Some(name)).await;
    let status = status(root)?;
    let selected = &status["sources"][name];
    if selected["snapshot"].is_object()
        && (selected["stale"] == false || selected["on_stale"] == "retain")
    {
        return Ok(selected.clone());
    }
    refreshed?;
    Err("Selected feed is unavailable or stale. Source configuration and retry state are retained; policy choices were not applied. Use policy feeds status, then policy feeds refresh NAME or choose another network policy with policy setup.".into())
}
pub fn status(root: &Path) -> Result<Value, Error> {
    let mut sources = serde_json::Map::new();
    for (name, source) in configuration(root)?.sources {
        let snapshot = status_snapshot(root, &name, &source)?;
        let state = state(root, &name, &source)?;
        let at = now();
        sources.insert(name.clone(), json!({"identity":name, "endpoint":source.redacted_endpoint(),
            "format":source.format, "scope":source.scope, "cadence_seconds":source.cadence_seconds,
            "max_age_seconds":source.max_age_seconds, "on_stale":source.on_stale,
            "on_unavailable":source.on_unavailable, "snapshot":snapshot.as_ref().map(|s| s.status_with_count(s.entries)),
            "evidence_age_seconds":snapshot.as_ref().map(|s| at.saturating_sub(s.evidence_time())),
            "stale":snapshot.as_ref().map(|s| !s.usable(&source, at)),
            "next_refresh":state.next_refresh, "last_attempt":state.last_attempt,
            "last_success":state.last_success, "last_failure":state.last_failure,
            "consecutive_failures":state.failures, "attempt_pending_or_interrupted":state.attempt_pending}));
    }
    Ok(json!({"policy_directory":root, "sources":sources,
        "automatic_refresh":"while the native proxy is running", "activation":"inspect policy show for the running policy"}))
}

/// One cancellable acquisition worker, driven by the existing policy watcher.
#[derive(Default)]
pub(crate) struct Refresh {
    worker: Option<tokio::task::JoinHandle<Result<(), Error>>>,
}
impl Refresh {
    pub(crate) async fn poll(&mut self, root: PathBuf) -> Result<(), Error> {
        if self
            .worker
            .as_ref()
            .is_some_and(|worker| !worker.is_finished())
        {
            return Ok(());
        }
        if let Some(worker) = self.worker.take() {
            worker.await??;
        }
        self.worker = Some(tokio::spawn(async move { refresh_due(&root, None).await }));
        Ok(())
    }
}
impl Drop for Refresh {
    fn drop(&mut self) {
        if let Some(worker) = &self.worker {
            worker.abort();
        }
    }
}

async fn refresh_due(root: &Path, selected: Option<&str>) -> Result<(), Error> {
    let config = configuration(root)?;
    if selected.is_some_and(|name| !config.sources.contains_key(name)) {
        return Err("unknown source".into());
    }
    let mut failed = false;
    for (name, source) in config.sources {
        if selected.is_some_and(|selected| selected != name) {
            continue;
        }
        if source.distributed {
            if selected.is_some() {
                return Err(
                    "this feed follows adopted signal updates; inspect signals status".into(),
                );
            }
            continue;
        }
        let dir = directory(root, &name);
        fs::create_dir_all(&dir)?;
        let _lock = match crate::host_platform::try_lock_host_state(&dir.join("refresh.lock")) {
            Ok(lock) => lock,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if selected.is_some() {
                    return Err(
                        "feed refresh is already in progress; inspect policy feeds status".into(),
                    );
                }
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        let mut state = state(root, &name, &source)?;
        if selected.is_none() && now() < state.next_refresh {
            continue;
        }
        let attempt = now();
        state.config_identity = source.adoption_identity();
        state.last_attempt = Some(attempt);
        // Reserve the next retry before I/O: interruption and restart do not
        // reset backoff or create an acquisition storm.
        if state.attempt_pending {
            state.failures = state.failures.saturating_add(1);
        }
        state.attempt_pending = true;
        let retry = source
            .retry_seconds
            .saturating_mul(1u64 << state.failures.min(31))
            .min(source.max_retry_seconds);
        state.next_refresh = attempt.saturating_add(retry);
        atomic(&dir.join("state.json"), &state)?;
        let result = async {
            update(root, &name, &source, &mut state).await?;
            if let Some(publication) = &source.publish {
                let accepted = snapshot(root, &name, &source, "accepted.json")?
                    .ok_or("feed publication has no accepted snapshot")?;
                crate::signals::distribute_list(root, publication, &accepted, &source).await?;
            }
            Ok::<(), Error>(())
        }
        .await;
        state.attempt_pending = false;
        match result {
            Ok(()) => {
                state.failures = 0;
                state.last_failure = None;
                state.last_success = Some(now());
                state.next_refresh = now().saturating_add(source.cadence_seconds);
            }
            Err(error) => {
                state.failures = state.failures.saturating_add(1);
                state.next_refresh = now().saturating_add(retry);
                state.last_failure = Some(error.to_string());
                failed = true;
            }
        }
        atomic(&dir.join("state.json"), &state)?;
    }
    if failed {
        return Err(
            "feed refresh rejected; inspect policy feeds status; accepted data is retained".into(),
        );
    }
    Ok(())
}
async fn update(root: &Path, name: &str, source: &Source, state: &mut State) -> Result<(), Error> {
    let current = snapshot(root, name, source, "accepted.json")?;
    let downloaded = download::fetch(root, name, source, state).await?;
    if downloaded.status == 304 {
        if current.is_none() {
            return Err("received 304 without an accepted snapshot".into());
        }
        return Ok(());
    }
    let source_sha256 = digest(&downloaded.body);
    let parse::ParsedFeed {
        entries,
        provider_observed_at,
        provider_version,
    } = parse::entries(source, &downloaded.body)?;
    if let Some(current) = &current {
        parse::validate_change(&current.entries, &entries, source.max_change_percent)?;
        if current.source_sha256 == source_sha256 {
            // A repeated fetch cannot make unchanged upstream evidence young.
            state.etag = downloaded.etag;
            state.last_modified = downloaded.last_modified;
            state.cache_endpoint = Some(downloaded.endpoint);
            return Ok(());
        }
    }
    let at = now();
    if provider_observed_at.is_some_and(|time| time > at) {
        return Err("provider evidence timestamp is in the future".into());
    }
    // Rollback retains the replaced snapshot. Fetching its membership again
    // cannot renew that evidence merely because another snapshot is selected.
    let previous = snapshot(root, name, source, "previous.json")?;
    let evidence_first_observed_at = current
        .iter()
        .chain(previous.iter())
        .filter(|known| known.entries == entries)
        .map(|known| known.evidence_first_observed_at)
        .min()
        .unwrap_or(at);
    let accepted = Snapshot {
        source: name.into(),
        endpoint: source.redacted_endpoint(),
        format: source.format,
        scope: source.scope,
        version: uuid::Uuid::new_v4().to_string(),
        source_sha256,
        acquired_at: at,
        evidence_first_observed_at,
        validated_at: at,
        provider_observed_at,
        provider_version,
        expires_at: None,
        withdrawn: false,
        entries,
        config_identity: source.identity(),
    };
    let dir = directory(root, name);
    // Recheck saved adoption after pending I/O. Old configuration cannot publish
    // a result into a newly selected source definition.
    let _policy_lock = crate::approvals::lock_policy(&root.join("policy.toml"))?;
    let adopted = configuration(root)?;
    if adopted
        .sources
        .get(name)
        .is_none_or(|s| s.adoption_identity() != source.adoption_identity())
    {
        return Err("source configuration changed during acquisition".into());
    }
    if let Some(current) = current {
        atomic(&dir.join("previous.json"), &current)?;
    }
    atomic(&dir.join("accepted.json"), &accepted)?;
    state.etag = downloaded.etag;
    state.last_modified = downloaded.last_modified;
    state.cache_endpoint = Some(downloaded.endpoint);
    Ok(())
}

/// Called with the host policy lock held. Acquisition and response rules share
/// the existing validated local snapshot owner, but never choose its effect.
pub(crate) fn adopt_signal(
    root: &Path,
    name: &str,
    update: &crate::signals::Update,
    body: &str,
) -> Result<(), Error> {
    fs::create_dir_all(directory(root, name))?;
    let config = configuration(root)?;
    let source = config
        .sources
        .get(name)
        .ok_or("unknown signal list target")?;
    if !source.distributed {
        return Err("signal target must be an explicitly distributed feed".into());
    }
    let current = snapshot(root, name, source, "accepted.json")?;
    let version = digest(&serde_json::to_vec(update)?);
    if let Some(current) = &current {
        let prefix = format!("{}:{}:", update.source_id, update.id);
        if let Some(revision) = current
            .provider_version
            .as_deref()
            .and_then(|v| v.strip_prefix(&prefix))
            .and_then(|v| v.parse::<u64>().ok())
        {
            if current.version == version {
                return Ok(());
            }
            if update.revision <= revision || update.observed_at < current.evidence_time() {
                return Err(
                    "distributed list cannot replace a newer accepted revision or evidence time"
                        .into(),
                );
            }
        }
    }
    let entries = if update.withdrawn {
        Vec::new()
    } else {
        let parsed = parse::entries(source, body.as_bytes())?;
        if let Some(current) = &current {
            parse::validate_change(&current.entries, &parsed.entries, source.max_change_percent)?;
        }
        parsed.entries
    };
    let at = now();
    let accepted = Snapshot {
        source: name.into(),
        endpoint: source.redacted_endpoint(),
        format: source.format,
        scope: source.scope,
        version,
        source_sha256: digest(body.as_bytes()),
        acquired_at: at,
        validated_at: at,
        evidence_first_observed_at: update.observed_at,
        provider_observed_at: Some(update.observed_at),
        provider_version: Some(format!(
            "{}:{}:{}",
            update.source_id, update.id, update.revision
        )),
        expires_at: Some(update.expires_at),
        withdrawn: update.withdrawn,
        entries,
        config_identity: source.identity(),
    };
    if current.as_ref() == Some(&accepted) {
        return Ok(());
    }
    let dir = directory(root, name);
    if let Some(current) = current {
        atomic(&dir.join("previous.json"), &current)?;
    }
    atomic(&dir.join("accepted.json"), &accepted)
}

fn show_status(value: &Value) -> Result<(), Error> {
    if crate::operator_output::json_requested() {
        return crate::operator_output::json(value);
    }
    crate::operator_output::field("Policy directory", &value["policy_directory"]);
    if let Some(sources) = value["sources"].as_object() {
        if sources.is_empty() {
            println!("No destination feeds configured. See policy feeds --help.");
        }
        for (name, source) in sources {
            println!(
                "{name}: {}",
                if source["snapshot"].is_null() {
                    "no accepted snapshot"
                } else if source["stale"] == true {
                    "stale"
                } else {
                    "current accepted snapshot"
                }
            );
            crate::operator_output::field("  Last failure", &source["last_failure"]);
            crate::operator_output::field(
                "  Evidence age (seconds)",
                &source["evidence_age_seconds"],
            );
        }
    }
    println!(
        "Refresh runs while the proxy is running. Use policy show to inspect active policy; --json retains full feed evidence."
    );
    Ok(())
}
