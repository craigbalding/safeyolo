//! A resource report and bounded idle observations from existing runtime owners.
//! No traffic contents, arbitrary NATS subjects or repair authority are exposed.
use crate::{Runtime, RuntimeState, audit};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

const HISTORY_SAMPLES: usize = 120;
const SAMPLE_SECONDS: u64 = 5;

pub(crate) fn json_owned_bytes(value: &Value) -> usize {
    use std::mem::size_of;
    match value {
        Value::String(text) => text.capacity(),
        Value::Array(values) => {
            values.capacity() * size_of::<Value>()
                + values.iter().map(json_owned_bytes).sum::<usize>()
        }
        Value::Object(values) => {
            values.len() * size_of::<(String, Value)>()
                + values
                    .iter()
                    .map(|(key, value)| key.capacity() + json_owned_bytes(value))
                    .sum::<usize>()
        }
        _ => 0,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub rss_growth_bytes: u64,
    pub queue_bytes: u64,
    pub sustain_seconds: u64,
    pub recovery_seconds: u64,
    pub cooldown_seconds: u64,
    pub storage_free_bytes: u64,
    pub nats_pending_bytes: u64,
    pub cpu_percent_one_core: u64,
    pub memory_percent: u64,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            rss_growth_bytes: 256 * 1024 * 1024,
            queue_bytes: 8 * 1024 * 1024,
            sustain_seconds: 30,
            recovery_seconds: 30,
            cooldown_seconds: 300,
            storage_free_bytes: 512 * 1024 * 1024,
            nats_pending_bytes: 8 * 1024 * 1024,
            cpu_percent_one_core: 90,
            memory_percent: 90,
        }
    }
}

/// Process-wide temporary work counters, not a payload archive. Returned buffers
/// stop belonging to the decoder when ownership transfers to its caller.
#[derive(Default)]
pub(crate) struct Temporary {
    current: AtomicU64,
    peak: AtomicU64,
    active: AtomicU64,
    completed: AtomicU64,
}
pub(crate) static DECODE: Temporary = Temporary::new();
pub(crate) static EXPORT: Temporary = Temporary::new();
pub(crate) static HTTP_BUFFER: Temporary = Temporary::new();
impl Temporary {
    const fn new() -> Self {
        Self {
            current: AtomicU64::new(0),
            peak: AtomicU64::new(0),
            active: AtomicU64::new(0),
            completed: AtomicU64::new(0),
        }
    }
    pub(crate) fn begin(&'static self) -> Work {
        self.active.fetch_add(1, Ordering::Relaxed);
        Work {
            owner: self,
            bytes: 0,
        }
    }
    fn report(&self) -> Value {
        json!({"active":self.active.load(Ordering::Relaxed),"owned_capacity_bytes":self.current.load(Ordering::Relaxed),"observed_peak_capacity_bytes":self.peak.load(Ordering::Relaxed),"completed":self.completed.load(Ordering::Relaxed)})
    }
}
pub(crate) struct Work {
    owner: &'static Temporary,
    bytes: u64,
}
impl Work {
    pub(crate) fn capacity(&mut self, bytes: usize) {
        let bytes = bytes as u64;
        let current = if bytes >= self.bytes {
            self.owner
                .current
                .fetch_add(bytes - self.bytes, Ordering::Relaxed)
                + bytes
                - self.bytes
        } else {
            self.owner
                .current
                .fetch_sub(self.bytes - bytes, Ordering::Relaxed)
                - (self.bytes - bytes)
        };
        self.bytes = bytes;
        self.owner.peak.fetch_max(current, Ordering::Relaxed);
    }
}
impl Drop for Work {
    fn drop(&mut self) {
        self.owner.current.fetch_sub(self.bytes, Ordering::Relaxed);
        self.owner.active.fetch_sub(1, Ordering::Relaxed);
        self.owner.completed.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Default)]
pub(crate) struct History {
    samples: VecDeque<Value>,
    incidents: std::collections::BTreeMap<&'static str, Incident>,
    baseline: Option<u64>,
    nats_start: Option<String>,
}
#[derive(Default)]
struct Incident {
    since: Option<f64>,
    active: bool,
    last: f64,
    last_value: u64,
    peak: u64,
    repeated: u64,
    recovery_since: Option<f64>,
}
impl Incident {
    fn observe(
        &mut self,
        now: f64,
        value: Option<u64>,
        threshold: u64,
        settings: &Settings,
    ) -> Option<Value> {
        let Some(value) = value else {
            self.recovery_since = None;
            if !self.active {
                self.since = None;
            }
            return None; // A gap never ends an incident or proves sustained pressure.
        };
        if threshold == 0 {
            return None;
        }
        self.peak = self.peak.max(value);
        let high = value >= threshold;
        let recovered = (value as u128) * 100 < (threshold as u128) * 80;
        if !recovered {
            self.recovery_since = None;
        }
        let state = if !self.active && high {
            let since = *self.since.get_or_insert(now);
            if now - since < settings.sustain_seconds as f64 {
                return None;
            }
            self.active = true;
            Some("entered")
        } else if self.active && recovered {
            let since = *self.recovery_since.get_or_insert(now);
            if now - since < settings.recovery_seconds as f64 {
                return None;
            }
            Some("recovered")
        } else if self.active
            && value
                >= self
                    .last_value
                    .saturating_add((threshold.max(self.last_value) / 2).max(1))
        {
            Some("worsened")
        } else if self.active
            && now - self.last >= settings.cooldown_seconds.max(SAMPLE_SECONDS) as f64
        {
            Some("continuing")
        } else {
            None
        };
        if !high && !self.active {
            self.since = None;
            self.peak = value;
        }
        let Some(state) = state else {
            self.repeated += 1;
            return None;
        };
        let event = json!({"state":state,"value":value,"threshold":threshold,"observed_since":self.since,
            "duration_seconds":self.since.map(|since|(now-since).max(0.)),"peak":self.peak,"suppressed_observations":self.repeated});
        self.last = now;
        self.last_value = value;
        self.repeated = 0;
        if state == "recovered" {
            self.active = false;
            self.since = None;
            self.recovery_since = None;
            self.peak = value;
        }
        Some(event)
    }
}

fn root(runtime: &Runtime) -> Option<std::path::PathBuf> {
    runtime
        .config
        .native_config_dir
        .clone()
        .or_else(|| {
            runtime
                .config
                .native_config_path
                .as_ref()?
                .parent()
                .map(std::path::Path::to_path_buf)
        })
        .or_else(|| {
            runtime
                .policy
                .as_ref()?
                .identity_root()
                .map(std::path::Path::to_path_buf)
        })
}

pub(crate) async fn report(
    state: &RuntimeState,
    subjects: Option<Vec<crate::traffic_view::ResourceSubject>>,
    deep: bool,
    offset: usize,
    stream: Option<String>,
) -> Result<Value, crate::Error> {
    let started = Instant::now();
    let runtime = state
        .read()
        .map_err(|_| "resource runtime unavailable")?
        .clone();
    if let Some(subjects) = subjects {
        // A subject read needs the retention owner only. Do not repeatedly
        // collect broker/process evidence or clone instance-wide history merely
        // to discard it after each selected subject's disclosure.
        return Ok(tokio::task::spawn_blocking(move || {
            let instance =
                root(&runtime).and_then(|root| crate::peer_support::events::instance(&root).ok());
            json!({"ts":timestamp(),"instance_id":instance,"runtime_id":runtime.instance_id,
                "retained_traffic":runtime.traffic_view.resources(Some(&subjects),deep)})
        })
        .await?);
    }
    let root = root(&runtime);
    let broker = if let Some(root) = root {
        crate::coord_rooms::resources(&root, deep, offset, stream.as_deref()).await
    } else {
        json!({"status":"not_configured"})
    };
    let result=tokio::task::spawn_blocking(move || {
        let mut report=current(&runtime,None,deep);
        report["nats"]=broker;
        let history=runtime.memory_monitor.resources.lock().unwrap_or_else(|e|e.into_inner());
        report["recent"]=json!({"samples":history.samples,"sample_interval_seconds":SAMPLE_SECONDS,"maximum_samples":HISTORY_SAMPLES,
            "meaning":"Observed samples and gaps, not exhaustive allocation peaks. Process identities delimit resets; missing values cannot establish recovery."});
        report["collection_micros"]=json!(started.elapsed().as_micros() as u64);
        report["recent_owned_bytes_estimate"]=json!(history.samples.iter().map(json_owned_bytes).sum::<usize>());
        report["last_observed_interval"]=history.samples.back().map(|s|json!({"sampled_at":s["ts"],"proxy_cpu_percent_one_core":s["proxy_process"]["interval_cpu_percent_one_core"],"nats_cpu_percent_one_core":s["nats"]["process"]["interval_cpu_percent_one_core"],"deltas":s["deltas"]})).unwrap_or(Value::Null);
        report["observed_peaks"]=json!({"proxy_rss_bytes":history.samples.iter().filter_map(|s|s["proxy_process"]["rss_bytes"].as_u64()).max(),"nats_rss_bytes":history.samples.iter().filter_map(|s|s["nats"]["process"]["rss_bytes"].as_u64()).max(),"meaning":"Maxima of retained successful samples only."});
        report["findings"]=findings(&report);
        report
    }).await?;
    Ok(result)
}

fn current(
    runtime: &Runtime,
    subjects: Option<&[crate::traffic_view::ResourceSubject]>,
    deep: bool,
) -> Value {
    let traffic = runtime.traffic_view.resources(subjects, deep);
    let process = super::process::sample(std::process::id());
    let instance = root(runtime).and_then(|root| crate::peer_support::events::instance(&root).ok());
    json!({"instance_id":instance,"runtime_id":runtime.instance_id,"sampled_at":crate::circuit_runtime::now(),"ts":timestamp(),
        "build_revision":env!("SAFEYOLO_BUILD_REVISION"),"build_profile":env!("SAFEYOLO_BUILD_PROFILE"),
        "proxy_process":process,"host_context":super::process::context(),"retained_traffic":traffic,
        "storage":runtime.config.data_dir.as_deref().or(runtime.config.native_config_dir.as_deref()).map(super::process::storage),
        "capture_writer":runtime.flow_recorder.resources(),"audit_queue":runtime.audit.resources(),"connection_records":runtime.memory_monitor.resource_counts(),"coord_queues":runtime.coord.resource_queues(),
        "temporary":{"decode":DECODE.report(),"export":EXPORT.report(),"http_buffer":HTTP_BUFFER.report()},"settings":runtime.config.resource_diagnostics,
        "interpretation":["Start with ranked retained_traffic contributors, capture_writer queue and temporary work. RSS, allocator storage, application capacity and disk bytes overlap and must not be summed.",
            "Unattributed residency is unresolved, not proven fragmentation, overhead or a leak. Allocator-free storage may not be immediately reclaimable. Use stats?allocator=true only for an explicit expensive allocator walk.",
            "Unmeasured owners include policy/cache metadata, TLS/protocol buffers, uninstrumented inspection intermediates, async NATS-client buffers and SQLite/compression working memory. Current capacities are lower bounds on application-owned memory."],
        "next_action":"Inspect the largest measured owner and its effective retention/backlog settings. Use --deep for bounded exact duplicate comparisons and broker detail. Diagnostic access permits reads; any repair needs its existing authority."})
}

fn findings(report: &Value) -> Value {
    let mut owners = vec![
        (
            "retained HTTP payload capacity",
            report["retained_traffic"]["http_owned_capacity_bytes"].as_u64(),
        ),
        (
            "retained WebSocket memory capacity",
            report["retained_traffic"]["websocket_owned_capacity_bytes"].as_u64(),
        ),
        (
            "retained WebSocket message records",
            report["retained_traffic"]["websocket_message_record_capacity_bytes"].as_u64(),
        ),
        (
            "retained flow record storage estimate",
            report["retained_traffic"]["flow_record_storage_bytes_estimate"].as_u64(),
        ),
        (
            "capture queue owned-byte estimate",
            report["capture_writer"]["queue"]["queued_owned_bytes_estimate"].as_u64(),
        ),
        (
            "audit queue owned-byte estimate",
            report["audit_queue"]["queued_owned_bytes_estimate"].as_u64(),
        ),
        (
            "temporary decoder capacity",
            report["temporary"]["decode"]["owned_capacity_bytes"].as_u64(),
        ),
        (
            "temporary export capacity",
            report["temporary"]["export"]["owned_capacity_bytes"].as_u64(),
        ),
        (
            "in-flight HTTP capture capacity",
            report["temporary"]["http_buffer"]["owned_capacity_bytes"].as_u64(),
        ),
    ];
    owners.sort_by_key(|(_, bytes)| std::cmp::Reverse(bytes.unwrap_or(0)));
    json!(
        owners
            .into_iter()
            .filter_map(|(owner, bytes)| bytes.map(|bytes| json!({"owner":owner,"bytes":bytes})))
            .collect::<Vec<_>>()
    )
}

fn timestamp() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .expect("UTC timestamp")
}

/// Current and historical records remain separately filterable after narrowing.
/// A retained collection never embeds a broader history behind one current row.
pub(crate) async fn disclose(
    state: &RuntimeState,
    grant: &crate::policy::support::Grant,
    deep: bool,
    offset: usize,
    stream: Option<String>,
) -> Vec<Value> {
    let scope = grant.diagnostics.as_ref().expect("diagnostic disclosure");
    let selected = |name: &str| scope.system_categories.iter().any(|s| s == name);
    let mut sources = Vec::new();
    for source in [
        "resource_summary",
        "resource_detail",
        "resource_instance_detail",
    ] {
        if !selected(source) {
            continue;
        }
        let targets: Vec<_> = if source == "resource_detail" {
            grant.targets.iter().map(Some).collect()
        } else {
            vec![None]
        };
        let mut rows = Vec::new();
        let mut status = "observed";
        for target in targets {
            let subjects = target.map(|t| {
                vec![crate::traffic_view::ResourceSubject {
                    agent_id: t.agent_id.clone(),
                    runs: scope.runs.get(&t.agent_id).cloned().unwrap_or_default(),
                }]
            });
            match report(
                state,
                subjects,
                deep && source != "resource_summary",
                offset,
                stream.clone(),
            )
            .await
            {
                Ok(mut report) => {
                    let recent = report.as_object_mut().and_then(|m| m.remove("recent"));
                    if source == "resource_summary" {
                        report["retained_traffic"]
                            .as_object_mut()
                            .map(|m| m.remove("contributors"));
                        report["nats"]
                            .as_object_mut()
                            .map(|m| m.remove("connections_page"));
                        if let Some(recent) = recent {
                            for sample in recent["samples"].as_array().into_iter().flatten() {
                                if scope.contains_time(sample["ts"].as_str().unwrap_or("")) {
                                    let mut sample = sample.clone();
                                    sample["nats"]
                                        .as_object_mut()
                                        .map(|m| m.remove("connections_page"));
                                    rows.push(json!({"source":source,"record":{"ts":sample["ts"],"observation":sample,"sample":"retained"}}));
                                }
                            }
                        }
                    } else if source == "resource_detail" {
                        report = json!({"ts":report["ts"],"instance_id":report["instance_id"],"runtime_id":report["runtime_id"],"retained_traffic":report["retained_traffic"]});
                    }
                    if scope.contains_time(report["ts"].as_str().unwrap_or("")) {
                        let mut row = json!({"source":source,"record":{"ts":report["ts"],"observation":report}});
                        if let Some(t) = target {
                            row["subject_id"] = json!(t.agent_id);
                            row["resource_runs"] =
                                json!(scope.runs.get(&t.agent_id).cloned().unwrap_or_default());
                        }
                        rows.push(row);
                    }
                }
                Err(_) => status = "unavailable",
            }
        }
        sources.push(json!({"source":source,"status":status,"rows":rows,"scope":if source=="resource_detail" {"selected subjects"} else {"explicit instance-wide system category"}}));
    }
    sources
}

/// Owned by the proxy lifecycle. Cancellation stops observation before writer
/// shutdown; no reader, request or NATS dependency drives the sampling clock.
pub(crate) struct Sampling(Option<tokio::task::JoinHandle<()>>);
impl Drop for Sampling {
    fn drop(&mut self) {
        if let Some(task) = &self.0 {
            task.abort();
        }
    }
}
impl Sampling {
    pub(crate) async fn stop(mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
            let _ = task.await;
        }
    }
}
pub(crate) fn start(state: RuntimeState) -> Sampling {
    let state = std::sync::Arc::downgrade(&state);
    Sampling(Some(tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(SAMPLE_SECONDS));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let Some(state) = state.upgrade() else {
                break;
            };
            let started = Instant::now();
            let runtime = match state.read() {
                Ok(r) => r.clone(),
                Err(_) => break,
            };
            runtime
                .memory_monitor
                .idle_sampling
                .store(true, Ordering::Relaxed);
            let broker = if let Some(root) = root(&runtime) {
                crate::coord_rooms::resources(&root, false, 0, None).await
            } else {
                json!({"status":"not_configured"})
            };
            let _ = tokio::task::spawn_blocking(move || sample(&runtime, broker, started)).await;
        }
    })))
}

fn sample(runtime: &Runtime, broker: Value, started: Instant) {
    let now = crate::circuit_runtime::now();
    let mut value = current(runtime, Some(&[]), false);
    // History contains instance totals, never destinations or agent names.
    let traffic = runtime.traffic_view.resource_totals();
    value["retained_traffic"] = traffic;
    value["retained_traffic"]
        .as_object_mut()
        .map(|m| m.remove("contributors"));
    value["nats"] = broker;
    if let Some(m) = value.as_object_mut() {
        m.remove("interpretation");
        m.remove("next_action");
    }
    value["collection_micros"] = json!(started.elapsed().as_micros() as u64);
    let mut history = runtime
        .memory_monitor
        .resources
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(previous) = history.samples.back() {
        for path in [vec!["proxy_process"], vec!["nats", "process"]] {
            let prior = path.iter().fold(previous, |v, k| &v[*k]);
            let current = path.iter().fold(&value, |v, k| &v[*k]);
            if prior["start_identity"] == current["start_identity"]
                && !current["start_identity"].is_null()
            {
                let dt = previous["sampled_at"]
                    .as_f64()
                    .map(|t| now - t)
                    .filter(|dt| *dt > 0.);
                let cpu = current["cpu_seconds"]
                    .as_f64()
                    .zip(prior["cpu_seconds"].as_f64())
                    .zip(dt)
                    .filter(|((a, b), _)| a >= b)
                    .map(|((a, b), dt)| (a - b) / dt * 100.);
                let at = if path.len() == 1 {
                    &mut value["proxy_process"]
                } else {
                    &mut value["nats"]["process"]
                };
                at["interval_cpu_percent_one_core"] = json!(cpu);
            }
        }
    }
    let rss = value["proxy_process"]["rss_bytes"].as_u64();
    if history.baseline.is_none() {
        history.baseline = rss;
    }
    let growth = rss
        .zip(history.baseline)
        .map(|(rss, base)| rss.saturating_sub(base));
    let number = |v: &Value| v.as_u64().or_else(|| v.as_str()?.parse::<u64>().ok());
    let prior = history.samples.back();
    let dt = prior
        .and_then(|p| p["sampled_at"].as_f64())
        .map(|t| now - t);
    let delta = |keys: &[&str]| {
        let old = keys.iter().fold(prior?, |v, k| &v[*k]);
        let new = keys.iter().fold(&value, |v, k| &v[*k]);
        number(new)?.checked_sub(number(old)?)
    };
    let capture_drops = delta(&["capture_writer", "queue_dropped"]);
    let audit_drops = delta(&["audit_queue", "dropped"]);
    let same_broker = prior.is_some_and(|p| {
        p["nats"]["server_start"] == value["nats"]["server_start"]
            && !value["nats"]["server_start"].is_null()
    });
    let nats_in = if same_broker {
        delta(&["nats", "in_bytes"])
    } else {
        None
    };
    let nats_out = if same_broker {
        delta(&["nats", "out_bytes"])
    } else {
        None
    };
    let deltas = json!({"interval_seconds":dt,"capture_drops":capture_drops,"audit_drops":audit_drops,
        "proxy_rss_bytes":value["proxy_process"]["rss_bytes"].as_u64().zip(prior.and_then(|p|p["proxy_process"]["rss_bytes"].as_u64())).map(|(a,b)|a as i128-b as i128),
        "nats_in_bytes_per_second":nats_in.zip(dt.filter(|dt|*dt>0.)).map(|(bytes,dt)|bytes as f64/dt),
        "nats_out_bytes_per_second":nats_out.zip(dt.filter(|dt|*dt>0.)).map(|(bytes,dt)|bytes as f64/dt),
        "limits":"Counter decreases and broker restarts have no derived delta. Collection gaps remain explicit."});
    let nats_slow =
        if prior.is_some_and(|p| p["nats"]["server_start"] == value["nats"]["server_start"]) {
            delta(&["nats", "slow_consumers"])
        } else {
            None
        };
    let nats_pending = value["nats"]["connections_page"]["clients"]
        .as_array()
        .map(|clients| {
            clients
                .iter()
                .filter_map(|c| c["pending_bytes"].as_u64())
                .sum::<u64>()
        });
    let nats_pending = nats_pending.filter(|bytes| {
        *bytes >= runtime.config.resource_diagnostics.nats_pending_bytes
            || value["nats"]["connections_page"]["total"]
                .as_u64()
                .is_some_and(|total| total <= 32)
    });
    let settings = &runtime.config.resource_diagnostics;
    let storage = value["storage"]["available_bytes"].as_u64().map(|free| {
        settings
            .storage_free_bytes
            .saturating_mul(2)
            .saturating_sub(free)
    });
    let status = |v: &Value| {
        v.as_str()
            .filter(|s| matches!(*s, "observed" | "unavailable"))
            .map(|s| u64::from(s == "unavailable"))
    };
    let queue = value["capture_writer"]["queue"]["queued_owned_bytes_estimate"].as_u64();
    let audit_queue = value["audit_queue"]["queued_owned_bytes_estimate"].as_u64();
    let coord_queue = value["coord_queues"]["pending_payload_bytes"]
        .as_u64()
        .filter(|bytes| {
            *bytes >= settings.queue_bytes || value["coord_queues"]["status"] == "observed"
        });
    let host = &value["host_context"];
    let memory = number(&host["container_current_bytes"])
        .zip(number(&host["container_limit_bytes"]))
        .filter(|(_, limit)| *limit > 0)
        .or_else(|| {
            host["host_total_bytes"]
                .as_u64()
                .zip(host["host_available_bytes"].as_u64())
                .filter(|(total, _)| *total > 0)
                .map(|(total, available)| (total.saturating_sub(available), total))
        })
        .map(|(used, limit)| ((used as u128) * 100 / (limit as u128)).min(u64::MAX as u128) as u64);
    let nats_failure = if value["nats"]["status"] == "not_configured" {
        None
    } else {
        Some(u64::from(
            value["nats"]["status"] == "unavailable"
                || value["nats"]["connections_page"]["status"] == "unavailable"
                || value["nats"]["jetstream"]["status"] == "unavailable",
        ))
    };
    if dt.is_some_and(|dt| dt > SAMPLE_SECONDS as f64 * 2.) {
        value["collection_gap_seconds"] = json!(dt);
        for incident in history.incidents.values_mut() {
            incident.since = if incident.active {
                incident.since
            } else {
                None
            };
            incident.recovery_since = None;
        }
    }
    let mut conditions = vec![
        (
            "memory_pressure",
            "host_context",
            memory,
            settings.memory_percent,
            false,
        ),
        (
            "coord_backlog",
            "coord",
            coord_queue,
            settings.queue_bytes,
            false,
        ),
        (
            "proxy_growth",
            "proxy",
            growth,
            settings.rss_growth_bytes,
            false,
        ),
        (
            "capture_backlog",
            "capture_writer",
            queue,
            settings.queue_bytes,
            false,
        ),
        (
            "audit_backlog",
            "audit",
            audit_queue,
            settings.queue_bytes,
            false,
        ),
        (
            "proxy_cpu",
            "proxy",
            value["proxy_process"]["interval_cpu_percent_one_core"]
                .as_f64()
                .filter(|v| v.is_finite() && *v >= 0.)
                .map(|v| v as u64),
            settings.cpu_percent_one_core,
            false,
        ),
        (
            "storage_headroom",
            "storage",
            storage,
            settings.storage_free_bytes,
            false,
        ),
        (
            "nats_backlog",
            "nats",
            nats_pending,
            settings.nats_pending_bytes,
            false,
        ),
        ("capture_drops", "capture_writer", capture_drops, 1, true),
        ("audit_drops", "audit", audit_drops, 1, true),
        ("nats_slow_consumers", "nats", nats_slow, 1, true),
        (
            "proxy_source",
            "proxy",
            status(&value["proxy_process"]["status"]),
            1,
            false,
        ),
        (
            "traffic_source",
            "retained_traffic",
            status(&value["retained_traffic"]["status"]),
            1,
            false,
        ),
        ("nats_source", "nats", nats_failure, 1, false),
        (
            "capture_source",
            "capture_writer",
            status(&value["capture_writer"]["queue"]["status"]),
            1,
            false,
        ),
        (
            "audit_source",
            "audit",
            status(&value["audit_queue"]["status"]),
            1,
            false,
        ),
        (
            "coord_source",
            "coord",
            status(&value["coord_queues"]["status"]),
            1,
            false,
        ),
        (
            "storage_source",
            "storage",
            status(&value["storage"]["status"]),
            1,
            false,
        ),
    ];
    value["deltas"] = deltas;
    if let Some(start) = value["nats"]["server_start"].as_str() {
        if history
            .nats_start
            .as_deref()
            .is_some_and(|old| old != start)
        {
            history.incidents.remove("nats_backlog");
            history.incidents.remove("nats_slow_consumers");
        }
        history.nats_start = Some(start.to_owned());
    }
    for (name, component, measurement, threshold, immediate) in conditions.drain(..) {
        let mut effective = settings.clone();
        if immediate {
            effective.sustain_seconds = 0;
        }
        if let Some(mut details) = history.incidents.entry(name).or_default().observe(
            now,
            measurement,
            threshold,
            &effective,
        ) {
            details["condition"] = json!(name);
            details["component"] = json!(component);
            if name == "storage_headroom" {
                details["value"] = value["storage"]["available_bytes"].clone();
                details["minimum_available_bytes"] =
                    json!(details["peak"].as_u64().map(|shortfall| {
                        settings
                            .storage_free_bytes
                            .saturating_mul(2)
                            .saturating_sub(shortfall)
                    }));
                details.as_object_mut().map(|d| d.remove("peak"));
                details["comparison"] = json!("below");
            }
            details["runtime_id"] = json!(runtime.instance_id);
            details["instance_id"] = value["instance_id"].clone();
            let process = if component == "nats" {
                &value["nats"]["process"]
            } else {
                &value["proxy_process"]
            };
            details["pid"] = process["pid"].clone();
            details["process_start_identity"] = process["start_identity"].clone();
            details["sample_interval_seconds"] = json!(SAMPLE_SECONDS);
            details["retained_http_capacity_bytes"] =
                value["retained_traffic"]["http_owned_capacity_bytes"].clone();
            details["largest_measured_owners"] = findings(&value);
            details["diagnosis"] = json!("resources");
            let mut event = audit::Event::new(
                "ops.resource_condition",
                audit::Kind::Ops,
                audit::Severity::Medium,
                "Resource condition changed",
            );
            event.details = details.into();
            let _ = runtime.audit.emit(event); // Existing bounded local writer; never wait on notification transport.
        }
    }
    history.samples.push_back(value);
    while history.samples.len() > HISTORY_SAMPLES {
        history.samples.pop_front();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resource_temporary_buffers_record_real_materialisation_and_release() {
        // These are the production buffering/decoding/export paths, not direct
        // counter updates. Other tests can share process-wide peaks.
        let body = vec![b'x'; 2 * 1024 * 1024];
        let mut buffer = crate::http_content::BufferedContent::new(None, false);
        buffer.push(&body);
        assert!(
            HTTP_BUFFER.report()["owned_capacity_bytes"]
                .as_u64()
                .unwrap()
                >= body.len() as u64
        );
        let decoded = crate::http_content::decode(&body, b"identity").unwrap();
        assert_eq!(decoded.len(), body.len());
        assert!(
            DECODE.report()["observed_peak_capacity_bytes"]
                .as_u64()
                .unwrap()
                >= body.len() as u64
        );
        let view = std::sync::Arc::new(crate::traffic_view::TrafficView::new(10, 8 * 1024 * 1024));
        let exchange = view.begin(crate::traffic_view::RequestInfo {
            id: "temporary-export".into(),
            connection_id: "c".into(),
            agent: None,
            method: "GET".into(),
            url: "https://owned.invalid/list".into(),
            headers: vec![],
            started: 1.,
        });
        exchange.response_head_observed(200, Some("HTTP/1.1"), vec![], Some(b"OK"));
        exchange.response_body(Some(&body));
        exchange.finish(None);
        let plan = view
            .export(
                "temporary-export",
                crate::traffic_view::ExportFormat::RawResponse,
            )
            .unwrap();
        let during = EXPORT.report();
        assert!(during["owned_capacity_bytes"].as_u64().unwrap() >= body.len() as u64);
        let completed = during["completed"].as_u64().unwrap();
        drop((plan, buffer, decoded));
        let after = EXPORT.report();
        assert!(after["completed"].as_u64().unwrap() > completed);
        eprintln!(
            "resource materialisation: 2 MiB HTTP buffer, decoder peak {}, export peak {}; after release export current {}, HTTP current {}",
            DECODE.report()["observed_peak_capacity_bytes"],
            during["observed_peak_capacity_bytes"],
            after["owned_capacity_bytes"],
            HTTP_BUFFER.report()["owned_capacity_bytes"]
        );
    }
    async fn changed_sample(runtime: &Runtime, previous: Option<f64>) {
        let started = Instant::now();
        loop {
            let at = runtime
                .memory_monitor
                .resources
                .lock()
                .unwrap()
                .samples
                .back()
                .and_then(|s| s["sampled_at"].as_f64());
            if at.is_some() && at != previous {
                break;
            }
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "idle resource sample did not complete"
            );
            tokio::task::yield_now().await;
        }
    }
    #[tokio::test(start_paused = true)]
    async fn resource_idle_sampling_emits_changes_and_bounds_retained_history() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("policy.json"), "{}").unwrap();
        let config=serde_json::from_value(json!({"listeners":[],"policy_file":directory.path().join("policy.json"),"data_dir":directory.path().join("data"),"readiness_file":directory.path().join("ready"),"audit_log_path":directory.path().join("audit.jsonl"),"flow_store_enabled":false,"flow_store_db_path":directory.path().join("unused.sqlite3"),"circuit_state_file":"",
            "resource_diagnostics":{"rss_growth_bytes":1,"queue_bytes":0,"nats_pending_bytes":0,"cpu_percent_one_core":0,"memory_percent":0,"storage_free_bytes":0,"sustain_seconds":0,"recovery_seconds":0}})).unwrap();
        let runtime =
            std::sync::Arc::new(Runtime::new(config, "resource-test", None, None).unwrap());
        runtime.memory_monitor.resources.lock().unwrap().baseline = Some(0);
        let state = std::sync::Arc::new(std::sync::RwLock::new(runtime.clone()));
        let sampling = start(state.clone());
        changed_sample(&runtime, None).await;
        for _ in 0..125 {
            let at = runtime
                .memory_monitor
                .resources
                .lock()
                .unwrap()
                .samples
                .back()
                .and_then(|s| s["sampled_at"].as_f64());
            tokio::time::advance(Duration::from_secs(5)).await;
            changed_sample(&runtime, at).await;
        }
        assert_eq!(
            runtime
                .memory_monitor
                .resources
                .lock()
                .unwrap()
                .samples
                .len(),
            HISTORY_SAMPLES
        );
        runtime.memory_monitor.resources.lock().unwrap().baseline = Some(u64::MAX);
        let at = runtime
            .memory_monitor
            .resources
            .lock()
            .unwrap()
            .samples
            .back()
            .and_then(|s| s["sampled_at"].as_f64());
        tokio::time::advance(Duration::from_secs(5)).await;
        changed_sample(&runtime, at).await;
        sampling.stop().await;
        assert!(
            runtime
                .audit
                .wait_for_drain(Duration::from_secs(2))
                .unwrap()
        );
        let text = std::fs::read_to_string(directory.path().join("audit.jsonl")).unwrap();
        let events: Vec<Value> = text
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|e| {
                e["event"] == "ops.resource_condition"
                    && e["details"]["condition"] == "proxy_growth"
            })
            .collect();
        assert_eq!(events.len(), 2, "{events:?}");
        assert_eq!(events[0]["details"]["state"], "entered");
        assert_eq!(events[1]["details"]["state"], "recovered");
        let history = runtime.memory_monitor.resources.lock().unwrap();
        let bytes = history.samples.iter().map(json_owned_bytes).sum::<usize>();
        let micros = history
            .samples
            .iter()
            .filter_map(|s| s["collection_micros"].as_u64())
            .max()
            .unwrap();
        eprintln!(
            "resource idle history: {} samples, {} estimated owned bytes, maximum collection {} us",
            history.samples.len(),
            bytes,
            micros
        );
        assert!(bytes < 4 * 1024 * 1024);
    }
    #[test]
    fn incidents_coalesce_oscillation_escalation_gaps_and_recovery() {
        let settings = Settings {
            sustain_seconds: 10,
            recovery_seconds: 10,
            cooldown_seconds: 60,
            ..Settings::default()
        };
        let mut incident = Incident::default();
        assert!(incident.observe(0., Some(100), 100, &settings).is_none());
        assert!(incident.observe(5., Some(99), 100, &settings).is_none());
        assert!(incident.observe(10., Some(100), 100, &settings).is_none());
        assert_eq!(
            incident.observe(20., Some(100), 100, &settings).unwrap()["state"],
            "entered"
        );
        assert!(incident.observe(30., Some(99), 100, &settings).is_none());
        assert!(incident.observe(40., None, 100, &settings).is_none());
        assert_eq!(
            incident.observe(45., Some(160), 100, &settings).unwrap()["state"],
            "worsened"
        );
        assert!(incident.observe(100., Some(160), 100, &settings).is_none());
        let summary = incident.observe(105., Some(160), 100, &settings).unwrap();
        assert_eq!(summary["state"], "continuing");
        assert_eq!(summary["peak"], 160);
        assert!(incident.observe(106., Some(79), 100, &settings).is_none());
        assert_eq!(
            incident.observe(116., Some(79), 100, &settings).unwrap()["state"],
            "recovered"
        );
        assert!(incident.observe(200., Some(79), 100, &settings).is_none());
    }

    #[test]
    fn unit_threshold_does_not_escalate_repeated_failure_and_gap_cannot_recover() {
        let settings = Settings {
            sustain_seconds: 0,
            recovery_seconds: 10,
            cooldown_seconds: 60,
            ..Settings::default()
        };
        let mut incident = Incident::default();
        assert_eq!(
            incident.observe(0., Some(1), 1, &settings).unwrap()["state"],
            "entered"
        );
        for now in 1..60 {
            assert!(
                incident
                    .observe(now as f64, Some(1), 1, &settings)
                    .is_none()
            );
        }
        assert_eq!(
            incident.observe(60., Some(1), 1, &settings).unwrap()["state"],
            "continuing"
        );
        assert!(incident.observe(61., Some(0), 1, &settings).is_none());
        assert!(incident.observe(70., None, 1, &settings).is_none());
        assert!(incident.observe(80., Some(0), 1, &settings).is_none());
        assert_eq!(
            incident.observe(90., Some(0), 1, &settings).unwrap()["state"],
            "recovered"
        );
    }
}
