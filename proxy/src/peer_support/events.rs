//! The host observes local controls once. Owners retain evidence; Coord carries
//! small references, never guest output or another copy of the audit stream.
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    Error,
    host_agents::Agent,
    policy::{Policy, support::Notification},
};

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Reference {
    pub event_id: String,
    pub instance_id: String,
    pub target: crate::policy::delegation::Agent,
    pub kind: Notification,
    pub source: String,
    pub run_id: Value,
    pub launch_id: Value,
    pub signal_id: Option<String>,
    pub source_id: String,
    pub sequence: u64,
    pub source_time: Value,
    pub observed_at: i64,
    pub expected_stop: bool,
    pub state: Value,
}

fn id(value: &Value) -> String {
    format!("evt-{}", &crate::approvals::pending::digest(value)[..32])
}

pub(crate) fn permits(
    policy: &Policy,
    instance: &str,
    principal: &str,
    reference: &Reference,
    selected: bool,
) -> Result<bool, Error> {
    if reference.instance_id != instance
        || policy.evidence_agent_id(&reference.target.name)
            != Some(reference.target.agent_id.as_str())
    {
        return Ok(false);
    }
    for grant in policy.support_grants().values() {
        if grant.active()
            && grant.instance_id == instance
            && grant.targets.contains(&reference.target)
            && (if reference.kind == Notification::ObservationHealth {
                observation_selected(grant, &reference.source_id)
            } else {
                !selected || grant.notifications.contains(&reference.kind)
            })
            && (reference.kind != Notification::NeedsOperator
                || grant.signal_rooms.contains(&reference.source_id))
            && super::checked_support_principal(policy, grant)?.as_deref() == Some(principal)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Health discloses only a selected source's availability, never target facts.
pub(crate) fn observation_selected(grant: &crate::policy::support::Grant, source: &str) -> bool {
    if let Some(room) = source.strip_prefix("signals:") {
        return grant.notifications.contains(&Notification::NeedsOperator)
            && grant.signal_rooms.iter().any(|selected| selected == room);
    }
    let kinds: &[Notification] = match source {
        "host_runtime" => &[
            Notification::SandboxAvailability,
            Notification::ControlAvailability,
            Notification::SandboxRecovered,
        ],
        "host_start" => &[Notification::LaunchFailed],
        "vm_incidents" => &[Notification::GuestIncident],
        "guest_command_supervisor" => &[
            Notification::CommandExit,
            Notification::CommandRestart,
            Notification::CommandFailed,
            Notification::SupervisorExit,
            Notification::SupervisorRestart,
        ],
        _ => &[],
    };
    if matches!(source, "host_run" | "host_launch" | "operational_records") {
        return !grant.notifications.is_empty();
    }
    kinds.iter().any(|kind| grant.notifications.contains(kind))
}

pub(crate) struct Observation {
    pub source: String,
    pub unavailable: Option<&'static str>,
}
impl Observation {
    fn new(source: &str, unavailable: bool) -> Self {
        Self {
            source: source.into(),
            unavailable: unavailable.then_some("source_unreadable"),
        }
    }
}

pub(crate) fn instance(root: &Path) -> Result<String, Error> {
    let instance = std::fs::read_to_string(root.join("data/instance_id"))?;
    let instance = instance.trim();
    if instance.is_empty() {
        return Err("owning instance identity missing".into());
    }
    Ok(instance.into())
}

fn observation_path(root: &Path, name: &str) -> PathBuf {
    root.join("agents")
        .join(name)
        .join("operational-observation.json")
}

fn retain(snapshot: &mut Value, kind: Notification, state: Value, expected_stop: bool) {
    let sequence = snapshot["sequence"].as_u64().unwrap_or(0) + 1;
    snapshot["sequence"] = json!(sequence);
    let event = json!({"sequence":sequence,"kind":kind,"state":state,"expected_stop":expected_stop,
        "at":time::OffsetDateTime::now_utc().unix_timestamp()});
    if !snapshot["events"].is_array() {
        snapshot["events"] = json!([]);
    }
    let events = snapshot["events"].as_array_mut().expect("array");
    events.push(event);
    if events.len() > 64 {
        events.drain(..events.len() - 64);
    }
}

fn healthy(value: &Value) -> bool {
    value["runtime_state"] == "running" && value["control_state"] == "ready"
}

/// A local backend observation is the authority for availability. This does
/// not inspect room traffic, checkpoints, attachment or model responsiveness.
pub(crate) async fn record_observation(
    root: &Path,
    agent: &Agent,
    run: &Value,
    health: Value,
) -> Result<Option<Value>, Error> {
    let path = observation_path(root, &agent.name);
    std::fs::create_dir_all(path.parent().ok_or("observation directory missing")?)?;
    let _lock = crate::host_platform::lock_host_state_async(&path.with_extension("lock")).await?;
    let current_run = crate::host_runs::read(&agent.name)
        .ok()
        .flatten()
        .unwrap_or(Value::Null);
    let current_launch = crate::guest_commands::read_state(
        &root
            .join("agents")
            .join(&agent.name)
            .join("current-launch.json"),
    )
    .ok()
    .flatten()
    .filter(|launch| launch["agent_id"] == agent.id)
    .unwrap_or(Value::Null);
    if current_run != *run || current_launch["launch_id"] != health["launch_id"] {
        return Ok(None);
    }
    let mut saved = crate::guest_commands::read_state(&path)?
        .filter(|saved| saved["agent_id"] == agent.id)
        .unwrap_or_else(|| json!({"agent_id":agent.id,"source_id":uuid::Uuid::new_v4().simple().to_string(),"sequence":0,"events":[]}));
    let before = saved["health"].clone();
    let expected_stop = matches!(run["state"].as_str(), Some("stopping" | "stopped"));
    let context = json!({"run_id":health["run_id"],"launch_id":health["launch_id"],
        "runtime_state":health["runtime_state"],"control_state":health["control_state"],
        "previous_runtime_state":before["runtime_state"],"previous_control_state":before["control_state"],
        "previous_expected_stop":saved["expected_stop"] == true});
    if before["runtime_state"] != health["runtime_state"]
        && (!before.is_null()
            || matches!(
                health["runtime_state"].as_str(),
                Some("degraded" | "unknown")
            )
            || (health["runtime_state"] == "stopped" && run["state"] == "running"))
    {
        retain(
            &mut saved,
            Notification::SandboxAvailability,
            context.clone(),
            expected_stop,
        );
    }
    if before["control_state"] != health["control_state"]
        && (!before.is_null()
            || matches!(
                health["control_state"].as_str(),
                Some("unknown" | "unavailable" | "recovered")
            ))
    {
        retain(
            &mut saved,
            Notification::ControlAvailability,
            context.clone(),
            expected_stop,
        );
    }
    if healthy(&health)
        && ((!before.is_null() && !healthy(&before))
            || (health["recovery_id"].is_string()
                && before["recovery_id"] != health["recovery_id"]))
    {
        retain(&mut saved, Notification::SandboxRecovered, context, false);
    }
    saved["health"] = health;
    saved["expected_stop"] = json!(expected_stop);
    crate::guest_commands::write_json(&path, &saved)?;
    Ok(Some(saved))
}

fn reference(
    instance: &str,
    agent: &Agent,
    source: &str,
    source_id: &str,
    run: Value,
    launch: Value,
    event: &Value,
) -> Result<Reference, Error> {
    let kind = serde_json::from_value(event["kind"].clone())?;
    let sequence = event["sequence"]
        .as_u64()
        .ok_or("source event has no sequence")?;
    Ok(Reference {
        event_id: id(&json!([instance, agent.id, source, source_id, sequence])),
        instance_id: instance.into(),
        target: crate::policy::delegation::Agent {
            name: agent.name.clone(),
            agent_id: agent.id.clone(),
        },
        kind,
        source: source.into(),
        run_id: run,
        launch_id: launch,
        signal_id: None,
        source_id: source_id.into(),
        sequence,
        source_time: event["at"]
            .as_f64()
            .filter(|at| at.is_finite())
            .map(|_| event["at"].clone())
            .ok_or("source event has no time")?,
        observed_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        expected_stop: event["expected_stop"] == true,
        state: event["state"].clone(),
    })
}

pub(crate) async fn observe(
    root: &Path,
    instance: &str,
    agent: &Agent,
) -> Result<(Vec<Reference>, Vec<Observation>), Error> {
    let directory = root.join("agents").join(&agent.name);
    let (run, run_unavailable) = match crate::host_runs::read(&agent.name) {
        Ok(run) => (run.unwrap_or(Value::Null), false),
        Err(_) => (Value::Null, true),
    };
    let mut observations = vec![Observation::new("host_run", run_unavailable)];
    let mut source_unavailable = false;
    let launch = match crate::guest_commands::read_state(&directory.join("current-launch.json")) {
        Ok(launch) => launch
            .filter(|launch| launch["agent_id"] == agent.id)
            .unwrap_or(Value::Null),
        Err(_) => {
            source_unavailable = true;
            Value::Null
        }
    };
    observations.push(Observation::new("host_launch", source_unavailable));
    source_unavailable = false;
    let start_failure =
        match crate::guest_commands::read_state(&directory.join("last-start-failure.json")) {
            Ok(failure) => failure.filter(|failure| failure["agent_id"] == agent.id),
            Err(_) => {
                source_unavailable = true;
                None
            }
        };
    observations.push(Observation::new("host_start", source_unavailable));
    source_unavailable = false;
    // Only runtime observation and its record lock share this deadline.
    // Earlier and later record sources retain their independent results.
    let runtime = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let mut health = crate::host_runs::observe(&agent.name).await;
        if crate::host_runs::read(&agent.name)
            .ok()
            .flatten()
            .unwrap_or(Value::Null)
            != run
        {
            return Ok((Vec::new(), Some("generation_changed")));
        }
        let unavailable = (!run.is_null()
            && (matches!(health["runtime_state"].as_str(), Some("unknown"))
                || matches!(
                    health["control_state"].as_str(),
                    Some("unknown" | "unavailable")
                )))
        .then_some("probe_unavailable");
        health = json!({"runtime_state":health["runtime_state"],"control_state":health["control_state"],
        "run_id":health["run_id"],"launch_id":launch["launch_id"],
        "recovery_id":start_failure.as_ref().filter(|failure|!failure["recovery"].is_null()).map(|failure|&failure["event_id"])});
        let Some(saved) = record_observation(root, agent, &run, health).await? else {
            return Ok((Vec::new(), Some("generation_changed")));
        };
        let mut refs = Vec::new();
        for event in saved["events"].as_array().into_iter().flatten() {
            refs.push(reference(
                instance,
                agent,
                "host_runtime",
                saved["source_id"]
                    .as_str()
                    .ok_or("host observation identity missing")?,
                event["state"]["run_id"].clone(),
                event["state"]["launch_id"].clone(),
                event,
            )?);
        }
        Ok::<_, Error>((refs, unavailable))
    }).await;
    let (mut refs, mut runtime_unavailable) = match runtime {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => (Vec::new(), Some("source_unreadable")),
        Err(_) => (Vec::new(), Some("probe_timeout")),
    };
    if let Some(failure) = &start_failure {
        let event = json!({"sequence":0,"kind":"launch_failed","at":failure["at"],"state":"failed","expected_stop":false});
        refs.push(reference(
            instance,
            agent,
            "host_start",
            failure["event_id"]
                .as_str()
                .ok_or("failed start identity missing")?,
            failure["run_id"].clone(),
            failure["launch_id"].clone(),
            &event,
        )?);
    }
    if launch["state"] == "failed"
        && !launch["launch_id"].is_null()
        && start_failure
            .as_ref()
            .is_none_or(|failure| failure["launch_id"] != launch["launch_id"])
    {
        let event = json!({"sequence":0,"kind":"launch_failed","at":time::OffsetDateTime::now_utc().unix_timestamp(),"state":"failed","expected_stop":false});
        refs.push(reference(
            instance,
            agent,
            "host_launch",
            launch["launch_id"]
                .as_str()
                .ok_or("launch identity missing")?,
            run["run_id"].clone(),
            launch["launch_id"].clone(),
            &event,
        )?);
    }
    // The shared-home record is guest-authored. Check its source binding and
    // project only enumerated transition metadata, never commands or output.
    let command = match crate::guest_commands::read_state(
        &directory.join("home/.safeyolo-command-supervisor.json"),
    ) {
        Ok(command) => command,
        Err(_) => {
            source_unavailable = true;
            None
        }
    };
    if let Some(command) = command.filter(|command| {
        command["name"] == agent.name
            && command["generation"] == run["run_id"]
            && command["supervision_id"] == launch["launch_id"]
            && !launch["launch_id"].is_null()
    }) {
        for event in command["operational_events"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let Ok(kind) = serde_json::from_value::<Notification>(event["kind"].clone()) else {
                source_unavailable = true;
                continue;
            };
            if !matches!(
                kind,
                Notification::CommandExit
                    | Notification::CommandRestart
                    | Notification::CommandFailed
                    | Notification::SupervisorExit
                    | Notification::SupervisorRestart
            ) {
                source_unavailable = true;
                continue;
            }
            let source = if kind == Notification::SupervisorExit {
                "guest_pid1"
            } else {
                "guest_command_supervisor"
            };
            let event = guest_event(event);
            let r = reference(
                instance,
                agent,
                source,
                launch["launch_id"]
                    .as_str()
                    .ok_or("launch identity missing")?,
                run["run_id"].clone(),
                launch["launch_id"].clone(),
                &event,
            );
            match r {
                Ok(r) => refs.push(r),
                Err(_) => source_unavailable = true,
            }
        }
    }
    observations.push(Observation::new(
        "guest_command_supervisor",
        source_unavailable,
    ));
    // A timed-out runtime probe still permits independent source health, but
    // no detailed references from a generation that changed during that probe.
    let current_launch = crate::guest_commands::read_state(&directory.join("current-launch.json"))
        .ok()
        .flatten()
        .filter(|launch| launch["agent_id"] == agent.id)
        .unwrap_or(Value::Null);
    if crate::host_runs::read(&agent.name)
        .ok()
        .flatten()
        .unwrap_or(Value::Null)
        != run
        || current_launch["launch_id"] != launch["launch_id"]
        || runtime_unavailable == Some("generation_changed")
    {
        refs.clear();
        runtime_unavailable = Some("generation_changed");
    }
    observations.push(Observation {
        source: "host_runtime".into(),
        unavailable: runtime_unavailable,
    });
    observations.push(Observation::new("operational_records", false));
    match crate::vm_incidents::list(root, instance, &agent.id) {
        Ok(result) => {
            let mut unavailable =
                result["unavailable"].as_u64().unwrap_or(0) > 0 || result["truncated"] == true;
            for incident in result["incidents"].as_array().into_iter().flatten() {
                let Some(at) = incident["detected_at"]
                    .as_str()
                    .and_then(crate::policy::support::diagnostics::timestamp)
                else {
                    unavailable = true;
                    continue;
                };
                let event = json!({"kind":"guest_incident","sequence":0,"at":at.unix_timestamp(),
                    "state":{"incident_id":incident["incident_id"],"classification":incident["classification"],
                    "finding":incident["finding"]},"expected_stop":false});
                refs.push(reference(
                    instance,
                    agent,
                    "vm_incidents",
                    incident["incident_id"]
                        .as_str()
                        .ok_or("incident identity missing")?,
                    incident["run_id"].clone(),
                    Value::Null,
                    &event,
                )?);
            }
            observations.push(Observation::new("vm_incidents", unavailable));
        }
        Err(_) => observations.push(Observation::new("vm_incidents", true)),
    }
    Ok((refs, observations))
}

pub(crate) fn evidence(root: &Path, reference: &Reference) -> Result<Value, Error> {
    let directory = root.join("agents").join(&reference.target.name);
    let event = match reference.source.as_str() {
        "vm_incidents" => crate::vm_incidents::manifest(root,&reference.instance_id,&reference.target.agent_id,&reference.source_id)
            .ok().filter(|record|record["run_id"]==reference.run_id)
            .map(|record|json!({"incident_id":record["incident_id"],"run_id":record["run_id"],"classification":record["classification"],
                "phase":record["phase"],"finding":record["finding"],"next_action":"Use approved diagnostic incident disclosure to read raw evidence. A notification grants no raw evidence or recovery authority."})),
        "host_runtime" => crate::guest_commands::read_state(&observation_path(root,&reference.target.name))?
            .filter(|saved| saved["agent_id"] == reference.target.agent_id && saved["source_id"] == reference.source_id)
            .and_then(|saved| saved["events"].as_array()?.iter().find(|event| event["sequence"] == reference.sequence).cloned()),
        "host_start" => crate::guest_commands::read_state(&directory.join("last-start-failure.json"))?
            .filter(|saved| saved["agent_id"] == reference.target.agent_id && saved["event_id"] == reference.source_id),
        "host_launch" => crate::guest_commands::read_state(&directory.join("current-launch.json"))?
            .filter(|saved| saved["agent_id"] == reference.target.agent_id && saved["launch_id"] == reference.launch_id)
            .map(|saved|json!({"launch_id":saved["launch_id"],"state":saved["state"],"exit_code":saved["exit_code"],"started_at":saved["started_at"]})),
        "guest_pid1" | "guest_command_supervisor" => crate::guest_commands::read_state(&directory.join("home/.safeyolo-command-supervisor.json"))?
            .filter(|saved| saved["name"] == reference.target.name && saved["generation"] == reference.run_id && saved["supervision_id"] == reference.launch_id)
            .and_then(|saved| saved["operational_events"].as_array()?.iter().find(|event| event["sequence"] == reference.sequence).cloned()),
        _ => return Err("unknown operational evidence owner".into()),
    };
    // Return the enumerated guest fields only. Even a forged guest event may
    // not smuggle command text or arbitrary source keys into host observations.
    let event = event.map(|event| match reference.source.as_str() {
        "guest_pid1" | "guest_command_supervisor" => guest_event(&event),
        _ => event,
    });
    Ok(
        json!({"source_status":if event.is_some(){"retained"}else{"details_unavailable"},"event":event,
        "message":"Source details can be replaced or pruned. A retained reference is not proof of complete audit history. Inspect the current target separately before any authorized action."}),
    )
}

fn guest_event(event: &Value) -> Value {
    let state = event["state"]
        .as_str()
        .filter(|state| {
            matches!(
                *state,
                "starting" | "running" | "restarting" | "stopped" | "failed" | "exited"
            )
        })
        .unwrap_or("unknown");
    let reason = event["reason"]
        .as_str()
        .filter(|reason| {
            matches!(
                *reason,
                "intentional-stop"
                    | "command-exit-clean"
                    | "command-exit-nonzero"
                    | "command-signal"
                    | "supervisor-restarted"
                    | "supervisor-error"
            )
        })
        .unwrap_or("unknown");
    json!({"sequence":event["sequence"].as_u64(),"kind":event["kind"].as_str().filter(|kind|matches!(*kind,"command_exit"|"command_restart"|"command_failed"|"supervisor_exit"|"supervisor_restart")),
        "at":event["at"].as_f64(),"state":state,"reason":reason,"exit_code":event["exit_code"].as_i64(),
        "exit_signal":event["exit_signal"].as_i64(),"wait_status":event["wait_status"].as_i64(),
        "restart_count":event["restart_count"].as_u64(),"expected_stop":event["expected_stop"] == true})
}

#[cfg(test)]
mod incident_tests {
    use super::*;

    #[tokio::test]
    async fn retained_incident_uses_numeric_event_time_without_a_live_guest_and_coalesces() {
        let root = tempfile::tempdir().unwrap();
        let config = root.path().join("config.toml");
        std::fs::write(&config, "admin_port=0\nlisteners=[]\n").unwrap();
        std::fs::write(
            root.path().join("policy.toml"),
            format!(
                "{}\n[agents.worker]\nagent_id='ag-11111111111111111111111111111111'\nfolder={}\n",
                include_str!("../../config/native/policy.toml"),
                serde_json::to_string(root.path().to_str().unwrap()).unwrap()
            ),
        )
        .unwrap();
        let instance = "sy-11111111111111111111111111111111";
        let id = "22222222222222222222222222222222";
        let agent_id = "ag-11111111111111111111111111111111";
        let path = root
            .path()
            .join("data/vm-incidents")
            .join(agent_id)
            .join("incidents")
            .join(id);
        std::fs::create_dir_all(&path).unwrap();
        let manifest = json!({"instance_id":instance,"agent_id":agent_id,"incident_id":id,
            "run_id":"33333333333333333333333333333333","detected_at":"2026-11-29T12:00:00Z",
            "classification":"kernel_warning","finding":"controlled retained warning","phase":"retained","artifacts":{}});
        std::fs::write(path.join("incident.json"), manifest.to_string()).unwrap();
        crate::host_platform::in_config(config, async {
            let agent = crate::host_agents::list().unwrap().remove(0);
            let first = observe(root.path(), instance, &agent).await.unwrap();
            let refs = first
                .0
                .iter()
                .filter(|r| r.kind == Notification::GuestIncident)
                .collect::<Vec<_>>();
            assert_eq!(refs.len(), 1);
            let reference = refs[0];
            assert_eq!(reference.source_time, json!(1795953600));
            assert_eq!(reference.run_id, manifest["run_id"]);
            assert_eq!(
                evidence(root.path(), reference).unwrap()["event"]["incident_id"],
                id
            );
            let again = observe(root.path(), instance, &agent).await.unwrap();
            assert_eq!(
                again
                    .0
                    .iter()
                    .find(|r| r.kind == Notification::GuestIncident)
                    .unwrap()
                    .event_id,
                reference.event_id
            );
            // One damaged retained record must not hide the other incident.
            let other = path.with_file_name("44444444444444444444444444444444");
            std::fs::create_dir(&other).unwrap();
            let mut bad = manifest.clone();
            bad["incident_id"] = json!(other.file_name().unwrap());
            bad["detected_at"] = json!("invalid");
            std::fs::write(other.join("incident.json"), bad.to_string()).unwrap();
            let (refs, health) = observe(root.path(), instance, &agent).await.unwrap();
            assert_eq!(
                refs.iter()
                    .filter(|r| r.kind == Notification::GuestIncident)
                    .count(),
                1
            );
            assert!(
                health
                    .iter()
                    .any(|h| h.source == "vm_incidents" && h.unavailable.is_some())
            );
        })
        .await;
    }
}
