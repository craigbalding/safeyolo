//! Native JetStream schedules. No calendar calculation or guest broker credential.
use super::*;
use async_nats::jetstream::{AckKind, consumer, stream};
use futures_util::StreamExt;
use tokio::task::{JoinHandle, JoinSet};

const STREAM: &str = "SY_LIFECYCLE";
const PREFIX: &str = "SY_LIFECYCLE";

fn activation_subject(id: &str) -> String {
    format!("{PREFIX}.schedule.{id}.activation")
}

#[doc(hidden)]
pub async fn stream(root: &Path) -> Result<stream::Stream, Error> {
    let js = coord_rooms::jetstream(root).await?;
    Ok(js
        .get_or_create_stream(stream::Config {
            name: STREAM.into(),
            subjects: vec![format!("{PREFIX}.>")],
            allow_message_schedules: true,
            allow_message_ttl: true,
            ..Default::default()
        })
        .await?)
}

pub(crate) async fn publish(
    root: &Path,
    subject: String,
    target: String,
    pattern: &str,
    timezone: Option<&str>,
    value: &Value,
) -> Result<(), Error> {
    let js = coord_rooms::jetstream(root).await?;
    let mut headers = async_nats::HeaderMap::new();
    headers.insert("Nats-Schedule", pattern);
    headers.insert("Nats-Schedule-Target", target);
    headers.insert("Nats-Schedule-TTL", "never");
    if let Some(zone) = timezone {
        headers.insert("Nats-Schedule-Time-Zone", zone);
    }
    js.publish_with_headers(subject, headers, serde_json::to_vec(value)?.into())
        .await?
        .await?;
    Ok(())
}

pub(super) async fn arm_stop(root: &Path, state: &Value, at: i64) -> Result<(), Error> {
    stream(root).await?;
    let stamp = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(at) * 1_000_000)?
        .format(&time::format_description::well_known::Rfc3339)?;
    let id = state["agent_id"]
        .as_str()
        .ok_or("missing lifecycle agent")?;
    let activation = state["activation_id"]
        .as_str()
        .ok_or("missing activation")?;
    publish(
        root,
        format!("{PREFIX}.schedule.{id}.{activation}"),
        format!("{PREFIX}.event.{id}.stop"),
        &format!("@at {stamp}"),
        None,
        &json!({"action":"stop","agent_id":id,"activation_id":activation,
            "run_id":state["run_id"],"configuration_revision":state["configuration_revision"],
            "stop_by":state["stop_by"]}),
    )
    .await
}

async fn reconcile(root: &Path, agents: &[Agent]) -> Result<(), Error> {
    let lifecycle: Vec<_> = agents.iter().filter(|a| a.lifecycle.is_some()).collect();
    let conn = coord_rooms::open(root)?;
    let retired=conn.prepare("SELECT agent_id FROM coord_lifecycle WHERE json_extract(document_json,'$.schedule_status') IS NOT NULL")?
        .query_map([],|r|r.get::<_,String>(0))?.collect::<Result<Vec<_>,_>>()?;
    if lifecycle.is_empty() && retired.is_empty() {
        return Ok(());
    }
    let stream = stream(root).await?;
    for id in retired {
        if !lifecycle.iter().any(|a| a.id == id) {
            stream.purge().filter(activation_subject(&id)).await?;
        }
    }
    let mut errors = Vec::new();
    for agent in lifecycle {
        let result = reconcile_agent(root, &stream, agent).await;
        let mut conn = coord_rooms::open(root)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut receipt =
            load(&tx, &agent.id)?.unwrap_or_else(|| json!({"agent_id":agent.id,"name":agent.name}));
        let status = json!({"configuration_revision":revision(agent)?,
            "state":if result.is_ok(){"adopted"}else{"unavailable"},
            "error":result.as_ref().err().map(ToString::to_string)});
        if receipt["schedule_status"] != status {
            receipt["schedule_status"] = status;
            save(&tx, &agent.id, &receipt)?;
        }
        tx.commit()?;
        if let Err(error) = result {
            errors.push(format!("{}: {error}", agent.name));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; ").into())
    }
}

async fn reconcile_agent(root: &Path, stream: &stream::Stream, agent: &Agent) -> Result<(), Error> {
    let config = agent.lifecycle.as_ref().unwrap();
    let subject = activation_subject(&agent.id);
    if config.paused || config.mode != Mode::Scheduled {
        stream.purge().filter(subject).await?;
        return Ok(());
    }
    let revision = revision(agent)?;
    if retained(root, &agent.id)?.is_some_and(|receipt| {
        receipt["schedule_observation"]["configuration_revision"] == revision
            && receipt["schedule_observation"]["next"] == "purge"
    }) {
        // A native terminal occurrence remains terminal after checked stop,
        // cutoff or proxy restart. Remove any already re-armed source too.
        stream.purge().filter(subject).await?;
        return Ok(());
    }
    let body = json!({"action":"start","agent_id":agent.id,"configuration_revision":revision});
    match stream.get_last_raw_message_by_subject(&subject).await {
        Ok(message) if message.payload.as_ref() == serde_json::to_vec(&body)? => return Ok(()),
        Ok(_) => {}
        Err(error) if error.kind() == stream::LastRawMessageErrorKind::NoMessageFound => {}
        Err(error) => return Err(error.into()),
    }
    // NATS can purge an exhausted source before the consumer saves its receipt.
    // Read its retained native event to close that gap without another schedule.
    match stream
        .get_last_raw_message_by_subject(&format!("{PREFIX}.event.{}.start", agent.id))
        .await
    {
        Ok(message)
            if message.payload.as_ref() == serde_json::to_vec(&body)?
                && message.headers.get("Nats-Scheduler").map(|h| h.as_str())
                    == Some(subject.as_str())
                && message
                    .headers
                    .get("Nats-Schedule-Next")
                    .map(|h| h.as_str())
                    == Some("purge") =>
        {
            return Ok(());
        }
        Ok(_) => {}
        Err(error) if error.kind() == stream::LastRawMessageErrorKind::NoMessageFound => {}
        Err(error) => return Err(error.into()),
    }
    publish(
        root,
        subject,
        format!("{PREFIX}.event.{}.start", agent.id),
        config.schedule.as_deref().unwrap(),
        config.timezone.as_deref(),
        &body,
    )
    .await?;
    Ok(())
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
            .ok_or("lifecycle configuration has no instance root")?
            .to_owned();
        let agents = crate::active_policy(&runtime)?.configured_agents()?;
        let has_active =
            host_platform::in_config(config.clone(), async { active_receipts(&root) }).await?;
        if agents.iter().all(|a| a.lifecycle.is_none()) && !has_active {
            return Ok(());
        }
        if self.task.as_ref().is_some_and(|t| t.is_finished()) {
            self.task.take().unwrap().await??;
        }
        if self.task.is_none() {
            self.task = Some(tokio::spawn(host_platform::in_config(
                config.clone(),
                run(root.clone(), runtime.clone()),
            )));
        }
        let result = host_platform::in_config(config, reconcile(&root, &agents)).await;
        match result {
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
    }
}

pub(super) fn cutoff_agent(root: &Path, agent_id: &str) -> Result<Option<Agent>, Error> {
    retained(root, agent_id)?
        .map(|receipt| {
            let name = receipt["name"]
                .as_str()
                .ok_or("cutoff worker name missing")?;
            // These fields belong to the admitted activation. A separate serialized
            // Agent is unnecessary, including when a retained receipt contains one.
            Agent::from_active(
                name,
                &json!({"agent_id":agent_id,"lifecycle":receipt["configuration"]}),
            )
        })
        .transpose()
}

async fn run(root: std::path::PathBuf, runtime: RuntimeState) -> Result<(), Error> {
    let stream = stream(&root).await?;
    let consumer = stream
        .get_or_create_consumer(
            "host_lifecycle",
            consumer::pull::Config {
                durable_name: Some("host_lifecycle".into()),
                filter_subject: format!("{PREFIX}.event.>"),
                ack_policy: consumer::AckPolicy::Explicit,
                ..Default::default()
            },
        )
        .await?;
    let mut messages = consumer.messages().await?;
    let mut jobs = JoinSet::new();
    for agent in crate::active_policy(&runtime)?.configured_agents()? {
        if let Some(receipt) = retained(&root, &agent.id)?
            && receipt["stop_request"]["status"] == "checking"
        {
            completion::interrupted(&agent, &receipt["stop_request"])?;
        }
    }
    loop {
        tokio::select! {
            message = messages.next() => {
                let message = message.ok_or("lifecycle schedule consumer ended")??;
                let info = message.info()?;
                let sequence = info.stream_sequence;
                let at = i64::try_from(info.published.unix_timestamp_nanos()/1_000_000)?;
                let event: Value = serde_json::from_slice(&message.payload)?;
                let headers = message.headers.as_ref().ok_or("native scheduled message headers missing")?;
                let scheduler = headers.get("Nats-Scheduler").ok_or("native schedule provenance missing")?.as_str();
                let next = headers.get("Nats-Schedule-Next").map(|h| h.as_str().to_owned());
                let agent_id = event["agent_id"].as_str().ok_or("schedule worker missing")?;
                let agent = if event["action"] == "start" {
                    let policy = crate::active_policy(&runtime)?;
                    policy.agent_name(agent_id).map(|name| policy.agent_metadata(name)).transpose()?.flatten()
                } else {
                    // A mandatory stop belongs to the admitted activation even
                    // after its definition is changed or removed from policy.
                    cutoff_agent(&root, agent_id)?
                };
                if let Some(agent) = agent {
                    let expected = if event["action"] == "start" {activation_subject(agent_id)}
                        else {format!("{PREFIX}.schedule.{agent_id}.{}", event["activation_id"].as_str().ok_or("cutoff activation missing")?)};
                    if scheduler != expected {
                        message.ack_with(AckKind::Term).await.map_err(|e|e.to_string())?;
                        continue;
                    }
                    if event["action"]=="start" && event["configuration_revision"]==revision(&agent)? {
                        let mut conn=coord_rooms::open(&root)?;
                        let tx=conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                        let mut receipt=load(&tx,&agent.id)?.unwrap_or_else(||json!({"agent_id":agent.id,"name":agent.name}));
                        if receipt["schedule_observation"]["sequence"].as_u64().unwrap_or(0)<sequence {
                            receipt["schedule_observation"]=json!({"configuration_revision":event["configuration_revision"],"sequence":sequence,"at":at,"next":next});
                            save(&tx,&agent.id,&receipt)?;
                        }
                        tx.commit()?;
                    }
                    // The native event is retained before its potentially uncertain effect.
                    // Activation and stop each reconcile exact current run under SetupLock.
                    let job_config = host_platform::config_path();
                    let active=runtime.clone();
                    jobs.spawn(host_platform::in_config(job_config, async move {
                        let result = if event["action"] == "start" {
                            let guard=||{
                                let current = PolicySource::Active(&active).agent(&agent)?;
                                if event["configuration_revision"] != revision(&current)? {
                                    return Err("active lifecycle schedule changed before execution".into());
                                }
                                Ok(())
                            };
                            activate(&agent,"start",None,None,false,&guard,Some(Occurrence {
                                sequence,at,revision:event["configuration_revision"].as_str().ok_or("schedule revision missing")?.into(),next,
                            }),PolicySource::Active(&active)).await
                        } else {
                            mandatory_stop(agent.clone(),&event,PolicySource::Active(&active)).await
                        };
                        message.ack().await.map_err(|e|e.to_string())?;
                        if let Err(error) = result {
                            // Receipt remains inspectable. Redelivery is not a selected retry.
                            let conn = coord_rooms::open(&host_platform::config_dir())?;
                            if let Some(mut receipt) = load(&conn,&agent.id)? {
                                let matching=if event["action"]=="start"{
                                    receipt["occurrence"]["sequence"]==sequence
                                }else{receipt["activation_id"]==event["activation_id"] && receipt["run_id"]==event["run_id"]};
                                if matching{
                                    receipt["error"]=json!(error.to_string());
                                    save(&conn,&agent.id,&receipt)?;
                                }else if event["action"]=="start"
                                    && receipt["schedule_status"]["configuration_revision"]==event["configuration_revision"]
                                    && receipt["last_start_sequence"].as_u64().unwrap_or(0)<sequence{
                                    receipt["start_error"]=json!({"configuration_revision":event["configuration_revision"],
                                        "sequence":sequence,"at":at,"error":error.to_string()});
                                    save(&conn,&agent.id,&receipt)?;
                                }
                            }
                            eprintln!("Worker lifecycle {}: {error}", agent.name);
                        }
                        Ok::<_,Error>(())
                    }));
                } else {
                    message.ack_with(AckKind::Term).await.map_err(|e|e.to_string())?;
                }
            }
            result = jobs.join_next(), if !jobs.is_empty() => {
                result.ok_or("lifecycle action disappeared")???;
            }
            _ = tokio::time::sleep(Duration::from_millis(250)) => {
                // Typed self-stop requests are retained in the lifecycle receipt,
                // rather than converted into a second Work queue.
                for agent in crate::active_policy(&runtime)?.configured_agents()? {
                    if let Some(receipt) = retained(&root,&agent.id)?
                        && receipt["stop_request"]["status"]=="accepted"
                    {
                        let mut conn=coord_rooms::open(&root)?;
                        let tx=conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                        let mut current=load(&tx,&agent.id)?.ok_or("lifecycle receipt disappeared")?;
                        if current["stop_request"]["status"]!="accepted" {continue;}
                        current["stop_request"]["status"]=json!("checking");
                        save(&tx,&agent.id,&current)?;
                        tx.commit()?;
                        let (job_config,state)=(host_platform::config_path(),runtime.clone());
                        jobs.spawn(host_platform::in_config(job_config,async move {
                            completion::execute(&state,&agent,&current).await
                        }));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;

    async fn reconcile_saved(root: &Path) -> Result<(), Error> {
        reconcile(root, &crate::host_agents::list()?).await
    }

    #[tokio::test]
    #[ignore = "requires the pinned native NATS binary"]
    async fn exhausted_native_schedule_survives_reconciliation_and_restart() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("data")).unwrap();
        std::fs::write(root.path().join("config.toml"), "").unwrap();
        std::fs::write(root.path().join("data/instance_id"), "sy-one-shot-proof").unwrap();
        let source = |schedule: &str| {
            format!(
                "[agents.worker]\nagent_id='ag-worker'\n[agents.worker.lifecycle]\nmode='scheduled'\nschedule={schedule:?}\n"
            )
        };
        // An already due @at is supported natively and delivers promptly.
        std::fs::write(
            root.path().join("policy.toml"),
            source("@at 2020-01-01T00:00:00Z"),
        )
        .unwrap();
        let binary = std::env::var("SAFEYOLO_COORD_NATS_BINARY").unwrap();
        assert!(std::env::var_os("SAFEYOLO_NATS_TEST_INSTANCE").is_some());
        coord_rooms::start(root.path(), Some(Path::new(&binary)), None, None)
            .await
            .unwrap();
        let result = std::panic::AssertUnwindSafe(host_platform::in_instance(
            root.path().to_owned(),
            async {
                reconcile_saved(root.path()).await.unwrap();
                let stream = stream(root.path()).await.unwrap();
                let subject = activation_subject("ag-worker");
                let event_subject = format!("{PREFIX}.event.ag-worker.start");
                let terminal = tokio::time::timeout(Duration::from_secs(5), async {
                    loop {
                        if let Ok(message) =
                            stream.get_last_raw_message_by_subject(&event_subject).await
                        {
                            break message;
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                })
                .await
                .unwrap();
                assert_eq!(
                    terminal.headers.get("Nats-Schedule-Next").unwrap().as_str(),
                    "purge"
                );
                let event: Value = serde_json::from_slice(&terminal.payload).unwrap();
                // Reconciliation can precede delivery to the lifecycle consumer.
                assert!(retained(root.path(), "ag-worker").unwrap().unwrap()
                    ["schedule_observation"]
                    .is_null());
                for _ in 0..3 {
                    reconcile_saved(root.path()).await.unwrap();
                    assert_eq!(
                        stream.get_last_raw_message_by_subject(&subject).await.unwrap_err().kind(),
                        stream::LastRawMessageErrorKind::NoMessageFound
                    );
                }
                // Both checked stop and mandatory cutoff retain this observation.
                // Each reconciliation reopens SQLite, as a new proxy does.
                for reason in ["selected completion evidence passed", "mandatory cutoff"] {
                    let receipt = json!({"agent_id":"ag-worker","phase":"stopped",
                        "resources_released":true,"result_reason":reason,
                        "schedule_observation":{"configuration_revision":event["configuration_revision"],
                            "sequence":terminal.sequence,"next":"purge"}});
                    save(&coord_rooms::open(root.path()).unwrap(), "ag-worker", &receipt).unwrap();
                    // Retire an already re-armed source as well as refusing a new one.
                    publish(root.path(),subject.clone(),event_subject.clone(),
                        "@at 2099-01-01T00:00:00Z",None,&event).await.unwrap();
                    reconcile_saved(root.path()).await.unwrap();
                    assert_eq!(
                        stream.get_last_raw_message_by_subject(&subject).await.unwrap_err().kind(),
                        stream::LastRawMessageErrorKind::NoMessageFound
                    );
                    assert_eq!(retained(root.path(), "ag-worker").unwrap().unwrap()["phase"], "stopped");
                }
                coord_rooms::stop(root.path()).await.unwrap();
                coord_rooms::start(root.path(), Some(Path::new(&binary)), None, None)
                    .await.unwrap();
                reconcile_saved(root.path()).await.unwrap();
                let stream = super::stream(root.path()).await.unwrap();
                assert_eq!(
                    stream.get_last_raw_message_by_subject(&subject).await.unwrap_err().kind(),
                    stream::LastRawMessageErrorKind::NoMessageFound
                );
                assert_eq!(stream.get_last_raw_message_by_subject(&event_subject).await.unwrap().sequence,
                    terminal.sequence);
                let agent = crate::host_agents::list().unwrap().remove(0);
                assert_eq!(next_occurrence(&agent,retained(root.path(),&agent.id).unwrap().as_ref())["state"],
                    "no_further_occurrence");
                // A changed one-shot revision and a recurring schedule can arm.
                for schedule in ["@at 2099-01-01T00:00:00Z", "@every 1s"] {
                    std::fs::write(root.path().join("policy.toml"), source(schedule)).unwrap();
                    reconcile_saved(root.path()).await.unwrap();
                    let armed = stream.get_last_raw_message_by_subject(&subject).await.unwrap();
                    assert_eq!(armed.headers.get("Nats-Schedule").unwrap().as_str(),schedule);
                    reconcile_saved(root.path()).await.unwrap();
                    assert_eq!(stream.get_last_raw_message_by_subject(&subject).await.unwrap().sequence,
                        armed.sequence);
                }
            },
        ))
        .catch_unwind()
        .await;
        coord_rooms::stop(root.path()).await.unwrap();
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    #[tokio::test]
    #[ignore = "requires the pinned native NATS binary"]
    async fn native_calendar_delivery_changed_configuration_and_cutoff() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("data")).unwrap();
        std::fs::write(root.path().join("config.toml"), "").unwrap();
        std::fs::write(
            root.path().join("data/instance_id"),
            "sy-native-calendar-proof",
        )
        .unwrap();
        let source = |schedule: &str, zone: Option<&str>| {
            format!(
                "[agents.worker]\nagent_id='ag-worker'\n[agents.worker.lifecycle]\nmode='scheduled'\nschedule={schedule:?}\n{}",
                zone.map_or(String::new(), |zone| format!("timezone={zone:?}\n"))
            )
        };
        std::fs::write(root.path().join("policy.toml"), source("@every 1s", None)).unwrap();
        let binary = std::env::var("SAFEYOLO_COORD_NATS_BINARY").unwrap();
        // The existing NATS fixture switch selects owned dynamic ports.
        assert!(std::env::var_os("SAFEYOLO_NATS_TEST_INSTANCE").is_some());
        coord_rooms::start(root.path(), Some(Path::new(&binary)), None, None)
            .await
            .unwrap();
        let result=std::panic::AssertUnwindSafe(host_platform::in_instance(root.path().to_owned(),async{
            reconcile_saved(root.path()).await.unwrap();
            let stream=stream(root.path()).await.unwrap();
            let original=stream.get_last_raw_message_by_subject(&activation_subject("ag-worker")).await.unwrap();
            reconcile_saved(root.path()).await.unwrap();
            assert_eq!(stream.get_last_raw_message_by_subject(&activation_subject("ag-worker")).await.unwrap().sequence,original.sequence);
            let consumer=stream.get_or_create_consumer("calendar-proof",consumer::pull::Config{
                durable_name:Some("calendar-proof".into()),filter_subject:format!("{PREFIX}.event.>"),
                ack_policy:consumer::AckPolicy::Explicit,..Default::default()
            }).await.unwrap();
            let mut messages=consumer.messages().await.unwrap();
            let message=tokio::time::timeout(Duration::from_secs(5),messages.next()).await.unwrap().unwrap().unwrap();
            assert_eq!(message.headers.as_ref().unwrap().get("Nats-Scheduler").unwrap().as_str(),activation_subject("ag-worker"));
            let next=message.headers.as_ref().unwrap().get("Nats-Schedule-Next").unwrap().as_str();
            assert!(timestamp(next).unwrap()>0);
            message.ack().await.unwrap();
            std::fs::write(root.path().join("policy.toml"),source("*/2 * * * * *",Some("Europe/Budapest"))).unwrap();
            reconcile_saved(root.path()).await.unwrap();
            let updated=stream.get_last_raw_message_by_subject(&activation_subject("ag-worker")).await.unwrap();
            assert!(updated.sequence>original.sequence);
            assert_eq!(updated.headers.get("Nats-Schedule-Time-Zone").unwrap().as_str(),"Europe/Budapest");
            let event=json!({"agent_id":"ag-worker","activation_id":"activation-proof","run_id":"run-proof",
                "configuration_revision":"revision-proof","stop_by":now()+30_000});
            arm_stop(root.path(),&event,now()-1000).await.unwrap();
            loop {
                let message=tokio::time::timeout(Duration::from_secs(5),messages.next()).await.unwrap().unwrap().unwrap();
                let body:Value=serde_json::from_slice(&message.payload).unwrap();
                message.ack().await.unwrap();
                if body["action"]=="stop" {
                    assert_eq!(body["run_id"],"run-proof");
                    assert_eq!(body["activation_id"],"activation-proof");
                    break;
                }
            }
            std::fs::write(root.path().join("policy.toml"),source("* * * * * *",Some("Missing/Zone"))).unwrap();
            assert!(reconcile_saved(root.path()).await.is_err());
        })).catch_unwind().await;
        coord_rooms::stop(root.path()).await.unwrap();
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }
}
