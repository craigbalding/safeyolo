//! The finite operator-action vocabulary. Pending approvals own decisions;
//! the desktop presenter owns preview execution and cleanup.

use std::{path::PathBuf, sync::Arc};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    RuntimeState,
    approvals::{Result, invalid, network_action::Decision, pending},
    audit::{Event, Kind, Severity, Writer},
    desktop_present::{self, Parameters, Route},
    host_agents, host_platform,
    policy::Policy,
};

pub(crate) mod diagnostic_lifetime;
pub(crate) mod host_health;
pub(crate) mod host_inspect;
pub(crate) mod service_triage;

pub const DESKTOP_PRESENT: &str = "desktop.present";
pub const WEB_PRESENT: &str = "web.publish";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) action_id: String,
    #[serde(default)]
    pub(crate) parameters: Value,
    pub(crate) reason: Option<String>,
}

pub fn config_path(state: &RuntimeState) -> Result<PathBuf> {
    let runtime = state.read().map_err(|_| invalid("runtime unavailable"))?;
    Ok(runtime
        .config
        .native_config_path
        .clone()
        .or_else(|| {
            runtime
                .config
                .native_config_dir
                .as_ref()
                .map(|root| root.join("config.toml"))
        })
        .unwrap_or_else(host_platform::config_path))
}

pub fn diagnostic_action(action: &Value) -> bool {
    matches!(
        action.as_str(),
        Some(service_triage::ACTION | host_health::ACTION | host_inspect::ACTION)
    )
}

pub(crate) fn configuration_current(state: &RuntimeState, action: &Value) -> bool {
    config_path(state).ok().is_some_and(|path| {
        if diagnostic_action(&action["action_id"]) {
            let available = if action["action_id"] == host_health::ACTION {
                host_health::available()
            } else if action["action_id"] == host_inspect::ACTION {
                host_inspect::available()
            } else {
                service_triage::available()
            };
            return available
                && action["configuration_revision"] == pending::digest(&action["action_id"])
                && host_platform::with_config(path, desktop_present::instance_id)
                    .is_ok_and(|instance| action["instance_id"] == instance);
        }
        host_platform::with_config(path, || {
            (if action["action_id"] == WEB_PRESENT {
                desktop_present::web::configuration_revision()
            } else {
                desktop_present::configuration_revision()
            })
            .is_ok_and(|revision| action["configuration_revision"] == revision)
        })
    })
}

fn requester(policy: &Policy, caller: &str) -> Result<host_agents::Agent> {
    policy
        .agent_metadata(caller)
        .map_err(|_| invalid("host agent identity is ambiguous"))?
        .ok_or_else(|| invalid("requesting agent was removed or replaced"))
}

pub(crate) async fn discover(state: &RuntimeState, policy: &Policy, caller: &str) -> Result<Value> {
    host_platform::in_config(config_path(state)?, async {
        let agent = requester(policy, caller)?;
        let prerequisite = desktop_present::action_prerequisites(&agent.name).await;
        let standing: Vec<_> = policy.issued_access(caller, service_triage::COLLECTION)
            .into_iter()
            .filter(|grant| diagnostic_lifetime::standing_action(&grant.action)
                && grant.active(policy) && configuration_current(state, &grant.action))
            .map(|grant| json!({"approval_id":grant.approval_id,"action_id":grant.action["action_id"],
                "parameters":grant.action["parameters"],"grant":grant.action["diagnostic_lifetime"]}))
            .collect();
        let grant = json!({"oneOf":[{"type":"object","required":["mode"],"additionalProperties":false,
            "properties":{"mode":{"const":"timed"},"calls":{"type":"integer","minimum":1,"maximum":10000}}},
            {"type":"object","required":["mode","calls"],"additionalProperties":false,
             "properties":{"mode":{"enum":["one_off","standing"]},"calls":{"type":"integer","minimum":1,"maximum":10000}}}]});
        let inspection = host_inspect::discovery(grant.clone());
        Ok(json!({"instance_id":host_inspect::instance_id(state),"standing_diagnostic_grants":standing,"actions":[{"action_id":DESKTOP_PRESENT,"name":"Present agent desktop",
            "description":"Start or reuse this agent's gated desktop preview for the operator. Optionally launch its guest browser.",
            "target":"requesting_agent","approval_required":true,"approval_option":"once",
            "parameters":{"type":"object","additionalProperties":false,"properties":{
                "browser_url":{"type":"string","description":"HTTP or HTTPS URL without credentials, or about:blank","maxLength":8192},
                "ttl_seconds":{"type":"integer","minimum":1,"maximum":86400,"default":900}}},
            "available":prerequisite.is_ok(),
            "presentation":prerequisite.as_ref().ok(),
            "diagnostic":prerequisite.err().map(|error| error.json()),
            "side_effects":["Start or reuse the managed guest desktop and gated preview.",
                "Use the host's local browser or configured Tailscale Serve route.",
                "Remove only this approval source when its finite lifetime expires; independent sources can preserve access."],
            "non_grants":["No change to network policy, service grants or credentials.","No public or Funnel exposure."]},
            {"action_id":WEB_PRESENT,"name":"Publish this guest's web app",
            "description":"Publish one HTTP port from this requesting guest without starting a desktop. The operator receives the gated URL.",
            "target":"requesting_agent","approval_required":true,"approval_option":"once",
            "parameters":{"type":"object","additionalProperties":false,"required":["guest_port","audience"],"properties":{
                "guest_port":{"type":"integer","minimum":1,"maximum":65535},
                "audience":{"type":"string","enum":["local","tailnet"]},
                "tailnet_port":{"type":"integer","minimum":1,"maximum":65535},
                "ttl_seconds":{"type":"integer","minimum":1,"default":900}}},
            "side_effects":["Open a gated publication bound to this exact guest run and port.","Use an independent foreground Serve mapping for tailnet access; stop or expiry removes only this publication."],
            "non_grants":["No desktop startup, peer-support grant, public/Funnel exposure or change to network/service/credential permissions."]},
            {"action_id":service_triage::ACTION,"name":"Triage a host service","target":"owning_instance",
             "description":"Inspect one Linux systemd service. After approval, GET /operator-actions/{approval_id}/{status|logs|processes|listeners} with the same agent run.",
             "available":service_triage::available(),"approval_required":true,"approval_option":"once",
             "parameters":{"type":"object","additionalProperties":false,"required":["unit"],"properties":{
                "unit":{"type":"string","description":"Exact system service name, including .service"},"grant":grant,
                "ttl_seconds":{"type":"integer","minimum":60,"maximum":3600,"default":1800}}}},
            {"action_id":host_health::ACTION,"name":"Inspect host health and capacity","target":"owning_instance",
             "description":"Inspect aggregate Linux host health and a bounded list of process resource counters. GET /operator-actions/{approval_id}/{capacity|contributors}.",
             "available":host_health::available(),"approval_required":true,"approval_option":"once",
             "parameters":{"type":"object","additionalProperties":false,"properties":{
                "grant":grant,"ttl_seconds":{"type":"integer","minimum":60,"maximum":3600,"default":1800}}}},
            inspection]}))
    }).await
}

pub(crate) fn agent_view(record: &pending::Record) -> Value {
    json!({"action_id":record.authority.action["action_id"],"action_request_id":record.approval_id,
        "approval_id":record.approval_id,"request_id":record.request_id,
        "status":if record.status == "pending" {"pending_approval"} else {record.status.as_str()},
        "result":agent_result(&record.result)})
}

/// Project only nonsecret execution facts from the reconciled canonical result.
pub(crate) fn agent_result(result: &Value) -> Value {
    let expires_at = result
        .get("expires_at")
        .unwrap_or(&result["issued_access"]["expires_at"]);
    let mut view = json!({"status":result["status"],"presentation":result["presentation"],
        "preview_active":result["preview_active"],"reused":result["reused"],
        "expires_at":expires_at,"diagnostic":result["diagnostic"]});
    if let Some(diagnostic) = view["diagnostic"].as_object_mut() {
        diagnostic.remove("operator_details");
    }
    if result["status"] == "started"
        && expires_at
            .as_str()
            .and_then(crate::policy::parse_expiry)
            .is_some_and(|expiry| time::OffsetDateTime::now_utc() >= expiry)
    {
        view["status"] = json!("expired");
    }
    view
}

pub(crate) async fn request(
    state: &RuntimeState,
    writer: &Arc<Writer>,
    policy: &Policy,
    caller: &str,
    run: &crate::host_runs::AgentRun,
    request_id: &str,
    mut input: Request,
) -> Result<Value> {
    let web = input.action_id == WEB_PRESENT;
    let health = input.action_id == host_health::ACTION;
    let inspect = input.action_id == host_inspect::ACTION;
    let triage = diagnostic_action(&json!(input.action_id));
    if input.action_id != DESKTOP_PRESENT && !web && !triage {
        return Err(invalid("unknown operator action"));
    }
    let diagnostic_lifetime = if triage {
        let lifetime = diagnostic_lifetime::Lifetime::from_request(&mut input.parameters)?;
        if lifetime.standing() && input.parameters.get("ttl_seconds").is_some() {
            return Err(invalid(
                "a standing diagnostic grant takes a call budget and no ttl_seconds",
            ));
        }
        lifetime
    } else {
        diagnostic_lifetime::Lifetime::Timed { calls: None }
    };
    let mut web_lifetime = None;
    let desktop_parameters = if triage {
        None
    } else if web {
        let parameters: desktop_present::web::Parameters =
            serde_json::from_value(input.parameters.clone()).map_err(|_| {
                invalid("supply guest_port, audience and optional tailnet_port/ttl_seconds")
            })?;
        parameters.validate().map_err(invalid)?;
        web_lifetime = Some(desktop_present::web::format_ttl(parameters.ttl_seconds));
        input.parameters = json!(parameters);
        None
    } else {
        let parameters: Parameters = if input.parameters.is_null() {
            Parameters::default()
        } else {
            serde_json::from_value(input.parameters.clone())
                .map_err(|_| invalid("supply typed desktop parameters only"))?
        };
        parameters.validate().map_err(invalid)?;
        input.parameters = json!(parameters);
        Some(parameters)
    };
    if input
        .reason
        .as_ref()
        .is_some_and(|reason| reason.len() > pending::context::MAX_FIELD_BYTES)
    {
        return Err(invalid("reason is limited to 2048 UTF-8 bytes"));
    }
    let path = config_path(state)?;
    host_platform::in_config(path.clone(), async {
        let agent = requester(policy, caller)?;
        if !run.current(policy) || run.agent != caller || run.agent_id != agent.id {
            return Err(invalid("trusted current-run requester identity required"));
        }
        let (mut action, effect) = if inspect {
            if !host_inspect::available() {
                return Ok(json!({"action_id":host_inspect::ACTION,"status":"unavailable"}));
            }
            let parameters = host_inspect::Parameters::parse(input.parameters)?;
            host_inspect::check_instance(&parameters,state)?;
            if let Some(message) = parameters.unavailable_reason().await {
                return Ok(json!({"action_id":host_inspect::ACTION,"status":"unavailable",
                    "diagnostic":{"message":message}}));
            }
            let pin = host_inspect::request_pin(&parameters)?;
            let lifetime = diagnostic_lifetime.effect(desktop_present::web::format_ttl(parameters.ttl_seconds));
            (json!({"kind":"operator_action","action_id":host_inspect::ACTION,"agent":agent.name,
                "instance_id":desktop_present::instance_id().map_err(|_| invalid("host instance unavailable"))?,
                "agent_id":agent.id,"run":run,"parameters":parameters,"process_identity":pin,
                "configuration_revision":pending::digest(&json!(host_inspect::ACTION))}),
                format!("Inspect {} · {lifetime}",parameters.subject(policy)))
        } else if health {
            let parameters = host_health::Parameters::parse(input.parameters)?;
            if !host_health::available() {
                return Ok(json!({"action_id":host_health::ACTION,"status":"unavailable",
                    "diagnostic":{"message":"Host capacity requires Linux procfs"}}));
            }
            let lifetime = diagnostic_lifetime.effect(desktop_present::web::format_ttl(parameters.ttl_seconds));
            (json!({"kind":"operator_action","action_id":host_health::ACTION,"agent":agent.name,
                "instance_id":desktop_present::instance_id().map_err(|_| invalid("host instance unavailable"))?,
                "agent_id":agent.id,"run":run,"parameters":parameters,
                "configuration_revision":pending::digest(&json!(host_health::ACTION))}),
                format!("Read host capacity, pressure and process resource counters · {lifetime}"))
        } else if triage {
            let parameters = service_triage::Parameters::parse(input.parameters)?;
            if !service_triage::available() {
                return Ok(json!({"action_id":service_triage::ACTION,"status":"unavailable",
                    "diagnostic":{"message":"Host service triage requires Linux systemd"}}));
            }
            let lifetime = diagnostic_lifetime.effect(desktop_present::web::format_ttl(parameters.ttl_seconds));
            (json!({"kind":"operator_action","action_id":service_triage::ACTION,"agent":agent.name,
                "instance_id":desktop_present::instance_id().map_err(|_| invalid("host instance unavailable"))?,
                "agent_id":agent.id,"run":run,"parameters":parameters.value(),
                "configuration_revision":pending::digest(&json!(service_triage::ACTION))}),
                format!("Read {} status, recent logs, process resource use and listeners · {lifetime}", parameters.unit))
        } else {
            let prerequisite = if web {
                let parameters = serde_json::from_value(input.parameters.clone()).map_err(|_| invalid("web parameters unavailable"))?;
                desktop_present::web::prerequisites(&agent.name, &parameters).await
            } else { desktop_present::action_prerequisites(&agent.name).await };
            let route = match prerequisite {
                Ok(route) => route,
                Err(error) => return Ok(json!({"action_id":input.action_id,"status":"unavailable","diagnostic":error.json()})),
            };
            let revision = if web {desktop_present::web::configuration_revision()} else {desktop_present::configuration_revision()}
                .map_err(|_| invalid("host publication configuration unavailable"))?;
            let action = json!({"kind":"operator_action","action_id":input.action_id,"agent":agent.name,
                "instance_id":desktop_present::instance_id().map_err(|_| invalid("desktop instance unavailable"))?,
                "agent_id":agent.id,"run":run,"parameters":input.parameters,"presentation":route,
                "configuration_revision":revision});
            let effect = if let Some(lifetime) = web_lifetime { format!("Publish this exact guest run's HTTP port {} to the {} audience for at most {lifetime} through a gated preview. No desktop starts. Stop, expiry or a changed run disconnects this publication; independent publications and unrelated Serve mappings remain. Network, credentials and service permissions stay unchanged.", input.parameters["guest_port"], if route == Route::Local {"host-local"} else {"tailnet"}) } else { format!("Present this exact worker run's managed desktop through the {} path once. {}Add a separate preview authority source for at most {} seconds. Independent preview sources remain. If no valid source remains, refuse future access and disconnect viewers on the next authority check. Browser opening and disclosed content cannot be undone. Network and service permissions stay unchanged.",
                if route == Route::Local {"local browser"} else {"configured gated tailnet"},
                if desktop_parameters.as_ref().is_some_and(|p| p.browser_url.is_some()) {"Open the validated URL in its guest browser. "} else {""},
                input.parameters["ttl_seconds"]) };
            (action, effect)
        };
        if triage && diagnostic_lifetime.calls().is_some() {
            action["diagnostic_lifetime"] = json!(diagnostic_lifetime);
            if diagnostic_lifetime.standing()
                && let Some(parameters) = action["parameters"].as_object_mut()
            {
                parameters.remove("ttl_seconds");
            }
        }
        let authority = pending::Authority {
            revision:pending::revision(policy, &action).ok_or_else(|| invalid("action authority unavailable"))?,
            resource_digest:pending::digest(&action), action,
            method:"POST".into(),scheme:"http".into(),port:None,
            options:vec![pending::OptionScope {id:diagnostic_lifetime.option().into(),effect,session_id:None,parameters:Value::Null}],
            expires_at:None,credential_bindings:Default::default(),
        };
        let submitted_reason_digest = input.reason.as_ref().map(|reason| pending::digest(&json!(reason)));
        let submitted_reason_bytes = input.reason.as_ref().map(String::len);
        let (work_writer, work_policy, work_id) = (writer.clone(), policy.clone(), request_id.to_owned());
        let record = tokio::task::spawn_blocking(move || {
            let record = work_writer.approvals().submit(authority, &work_id, &work_policy)?;
            work_writer.approvals().decide(&record.approval_id, |record| {
                if record.status == "pending" && record.untrusted_reason_text.is_none() {
                    record.untrusted_reason_text = input.reason;
                }
                Ok(())
            })?.ok_or_else(|| invalid("approval unavailable"))
        }).await.map_err(|_| invalid("pending action unavailable"))??;
        let mut event = event(&record, "agent.operator_action_requested",
            if inspect { "Host inspection requested" } else if health { "Host health requested" } else if triage { "Host service triage requested" } else { "Operator preview requested" });
        event.request_id = Some(request_id.into());
        event.approval = Some(crate::audit::Approval {
            required: record.status == "pending",
            approval_type: if triage {crate::audit::ApprovalType::Diagnostic} else if web {crate::audit::ApprovalType::WebPublish} else {crate::audit::ApprovalType::DesktopPresent},
            key: record.approval_id.clone(), target: format!("{}:{}", input.action_id, agent.id),
            scope_hint: json!({"agent_id":agent.id}).into(),
        });
        event.details = json!({"approval_id":record.approval_id,"authority_digest":record.authority_digest,
            "action_id":record.authority.action["action_id"],"validated_action":record.authority.action,
            "untrusted_reason_text":record.untrusted_reason_text,
            "submitted_reason_digest":submitted_reason_digest,"submitted_reason_bytes":submitted_reason_bytes,
            "request_count":record.request_count,"last_requested_at":record.last_requested_at}).into();
        let mut view = agent_view(&record);
        view["request_history"] = writer.approvals().request_history(&record)?;
        view["attention"] = json!(record.attention);
        if writer.emit_confirmed(event).await.is_err() {
            view["audit_status"] = json!("unavailable; the canonical pending request is saved");
        }
        if !triage {
            let runtime = state.read().map_err(|_| invalid("runtime unavailable"))?.clone();
            pending::delegation::notify(&runtime, &record).await;
        }
        Ok(view)
    }).await
}

fn event(record: &pending::Record, name: &'static str, summary: &str) -> Event {
    let from_agent = name == "agent.operator_action_requested";
    let reviewer = record.result["issued_access"]["reviewer"]["name"]
        .as_str()
        .or_else(|| record.result["decided_by"]["name"].as_str())
        .filter(|name| *name != "operator");
    let mut event = Event::new(
        name,
        if from_agent { Kind::Agent } else { Kind::Admin },
        Severity::High,
        summary,
    );
    event.agent = record.authority.action["agent"].as_str().map(str::to_owned);
    event.request_id = Some(record.request_id.clone());
    event.attribution = Some(crate::audit::Attribution {
        evidence_owner: event.agent.clone(),
        trusted_transport_identity: reviewer
            .map(str::to_owned)
            .or_else(|| from_agent.then(|| event.agent.clone()).flatten()),
        initiator: Some(if from_agent || reviewer.is_some() {
            crate::audit::Initiator::Agent
        } else {
            crate::audit::Initiator::Operator
        }),
        status: Some(crate::audit::AttributionStatus::Resolved),
        provenance: None,
    });
    let mut result = record.result.clone();
    if let Some(diagnostic) = result.get_mut("diagnostic").and_then(Value::as_object_mut) {
        diagnostic.remove("operator_details");
    }
    event.details =
        json!({"approval_id":record.approval_id,"authority_digest":record.authority_digest,
        "action_id":record.authority.action["action_id"],"status":record.status,"result":result})
        .into();
    event
}

pub(crate) fn mark_execution_interrupted(result: &mut Value) {
    result["status"] = json!("outcome_unknown");
    result["diagnostic"] = json!({"code":"preview_execution_interrupted","message":"Inspect the preview and guest before a new request. SafeYolo did not replay the recovered decision.","graph":"triage-desktop-preview"});
}

/// Called by the existing process-owned approval mutation path. Commit the
/// decision before the side effect. A retry reads the saved outcome and never
/// replays an effect whose completion was interrupted.
pub(crate) fn resolve(
    state: &RuntimeState,
    writer: &Writer,
    id: &str,
    decision: Decision,
    option: Option<&str>,
    reviewer: Option<(&crate::peer_support::Caller, &str)>,
) -> Result<(u16, Value)> {
    let path = config_path(state)?;
    let mut execute = false;
    let mut decided = false;
    let record = writer
        .approvals()
        .decide(id, |record| {
            let policy = state
                .read()
                .map_err(|_| invalid("runtime unavailable"))?
                .policy
                .clone()
                .ok_or_else(|| invalid("policy unavailable"))?;
            let triage = diagnostic_action(&record.authority.action["action_id"]);
            if triage && reviewer.is_some() {
                return Err(invalid("host diagnostics require a host operator decision"));
            }
            let outcomes = crate::approvals::outcome_port::for_state(Some(state));
            let delegated = reviewer
                .map(|(run, name)| {
                    pending::delegation::authorize(
                        &policy,
                        record,
                        run,
                        name,
                        option.unwrap_or("once"),
                        outcomes.as_ref(),
                    )
                })
                .transpose()?;
            if record.status != "pending" { return Ok(()); }
            if matches!(decision, Decision::Approve) {
                let receipt = match record.committed(&policy)? {
                    Some(receipt) => Some(receipt),
                    None => record.committed(&pending::saved_policy(state, &policy)?)?,
                };
                if let Some(receipt) = receipt {
                    record.status = "approved".into();
                    record.option = receipt["option"].as_str().map(str::to_owned);
                    record.result = receipt["result"].clone();
                    if !triage {
                        mark_execution_interrupted(&mut record.result);
                    }
                    return Ok(());
                }
            }
            let current = pending::current_view(writer, &policy, record, Some(state))?;
            if current["status"] != "pending" {
                record.status = current["status"].as_str().unwrap_or("superseded").into();
                if record.status == "approved" {
                    // A committed policy receipt with a missing canonical save
                    // is recovery evidence, never permission to replay an effect.
                    record.option = current["option"].as_str().map(str::to_owned);
                    record.result = current["result"].clone();
                    if !triage {
                        mark_execution_interrupted(&mut record.result);
                    }
                }
                return Ok(());
            }
            let lifetime = if triage {
                diagnostic_lifetime::Lifetime::parse(&record.authority.action["diagnostic_lifetime"])?
            } else {
                diagnostic_lifetime::Lifetime::Timed { calls: None }
            };
            let mut issued = if let Some(issued) = delegated { issued } else {
                pending::delegation::issue(&policy, record, "", None, option.unwrap_or(lifetime.option()))?
            };
            if lifetime.standing() {
                issued.expires_at = None;
            }

            if matches!(decision, Decision::Reject) {
                record.status = "rejected".into();
                record.result = json!({"status":"denied","decided_by":issued.reviewer,"delegation":issued.delegation,"delegation_revision":issued.delegation_revision});
            } else {
                let selected = record
                    .authority
                    .selected_option(option)
                    .ok_or_else(|| invalid("select this action's once option"))?;
                if issued.action["action_id"] == host_inspect::ACTION
                    && host_inspect::deferred_target(&issued.action["parameters"])
                {
                    let parameters = host_inspect::Parameters::parse(issued.action["parameters"].clone())?;
                    issued.action["process_identity"] = host_inspect::pin(&parameters)?;
                }
                record.option = Some(selected.id.clone());
                record.status = "approved".into();
                record.result = if triage {
                    json!({"status":"triage_granted","issued_access":issued})
                } else {
                    json!({"status":"starting","execution_session_id":writer.approvals().session_id,"issued_access":issued})
                };
                let policy_path=state.read().map_err(|_| invalid("runtime unavailable"))?.config.policy_file.clone().ok_or_else(|| invalid("policy path unavailable"))?;
                crate::edit_native_policy(state,true, |source| {
                    let saved=policy.reload_native_source(source,&policy_path).map_err(|e| invalid(e.to_string()))?;
                    // The active generation owns eligibility. The saved
                    // target must still match before adding its grant.
                    let active = crate::active_policy(state).map_err(|error| invalid(error.to_string()))?;
                    if !issued.active_snapshot(&active)
                        || pending::revision(&saved, &issued.action).as_deref() != Some(issued.policy_revision.as_str())
                        || !configuration_current(state,&issued.action) {
                        return Err(invalid("operator action target changed before activation"));
                    }
                    let (mut document,context)=crate::policy::parse_toml_for_edit(source).map_err(|e| invalid(e.to_string()))?;
                    let collection = if triage { service_triage::COLLECTION } else { "desktop_grants" };
                    document["agents"][&issued.beneficiary.agent][collection][&record.approval_id]=toml_edit::value(serde_json::to_string(&issued).map_err(|_| invalid("operator action grant encoding unavailable"))?);
                    pending::save_receipt(&mut document,record)?;
                    Ok(((),crate::policy::restore_large_toml_integers(&document.to_string(),&context)))
                }).map_err(|e| invalid(e.to_string()))?;
                execute = !triage;
            }
            decided = true;
            Ok(())
        })?
        .ok_or_else(|| invalid("approval unavailable"))?;
    let handle = tokio::runtime::Handle::current();
    let mut operator_preview = None;
    let mut audit_unavailable = false;
    if decided {
        audit_unavailable = handle
            .block_on(writer.emit_confirmed(event(
                &record,
                "admin.approval_decided",
                if diagnostic_action(&record.authority.action["action_id"]) {
                    "Host diagnostics decision saved"
                } else {
                    "Operator preview decision saved"
                },
            )))
            .is_err();
    }
    if execute {
        let route: Route = serde_json::from_value(record.authority.action["presentation"].clone())
            .map_err(|_| invalid("saved presentation unavailable"))?;
        let agent_id = record.authority.action["agent_id"]
            .as_str()
            .ok_or_else(|| invalid("saved target unavailable"))?;
        let issued: crate::policy::delegation::IssuedAccess =
            serde_json::from_value(record.result["issued_access"].clone())
                .map_err(|_| invalid("saved preview authority unavailable"))?;
        let authority = crate::desktop_preview::PreviewAuthority::Action {
            issued: Box::new(issued.clone()),
            state: state.clone(),
            store: writer.approvals().clone(),
            renewed_until: None,
        };
        let result = handle.block_on(host_platform::in_config(path, async {
            if record.authority.action["action_id"] == WEB_PRESENT {
                let parameters =
                    serde_json::from_value(record.authority.action["parameters"].clone())
                        .map_err(|_| desktop_present::web::invalid_parameters())?;
                desktop_present::web::present(state, agent_id, &parameters, Some(authority)).await
            } else {
                let parameters: Parameters =
                    serde_json::from_value(record.authority.action["parameters"].clone())
                        .map_err(|_| desktop_present::web::invalid_parameters())?;
                desktop_present::present_action(
                    state,
                    agent_id,
                    &parameters,
                    route,
                    &record.approval_id,
                    authority,
                )
                .await
            }
        }));
        let result = match result {
            Ok(value) => {
                let result = json!({"status":"started","presentation":route,"reused":value["reused"],"expires_at":issued.expires_at,"issued_access":issued});
                if reviewer.is_none() {
                    operator_preview = Some(value);
                }
                result
            }
            Err(error) => {
                json!({"status":"failed","diagnostic":error.operator_json(),"issued_access":issued})
            }
        };
        let record = writer
            .approvals()
            .decide(id, |record| {
                record.result = result;
                Ok(())
            })?
            .ok_or_else(|| {
                invalid("action result unavailable; inspect the preview before requesting again")
            })?;
        audit_unavailable |= handle
            .block_on(writer.emit_confirmed(event(
                &record,
                "admin.operator_action_result",
                "Operator preview action completed",
            )))
            .is_err();
    }
    let record = writer
        .approvals()
        .get(id)?
        .ok_or_else(|| invalid("action unavailable"))?;
    let policy = state
        .read()
        .map_err(|_| invalid("runtime unavailable"))?
        .policy
        .clone()
        .ok_or_else(|| invalid("policy unavailable"))?;
    let mut view = pending::current_view(writer, &policy, &record, Some(state))?;
    if reviewer.is_none() && view["result"]["status"] == "started" {
        operator_preview = preview(state, &record, true);
    }
    if let Some(presentation) = operator_preview {
        view["operator_preview"] = presentation;
    }
    if audit_unavailable {
        view["audit_status"] = json!("unavailable; the canonical decision and result are saved");
    }
    Ok((
        if matches!(record.status.as_str(), "expired" | "superseded") {
            409
        } else {
            200
        },
        view,
    ))
}

pub(crate) fn preview(
    state: &RuntimeState,
    record: &pending::Record,
    require_source: bool,
) -> Option<Value> {
    let path = config_path(state).ok()?;
    let agent_id = publication_key(&record.authority.action)?;
    tokio::runtime::Handle::current().block_on(host_platform::in_config(
        path,
        desktop_present::inspect(
            &agent_id,
            require_source.then_some(record.approval_id.as_str()),
        ),
    ))
}

pub(crate) fn publication_key(action: &Value) -> Option<String> {
    let agent_id = action["agent_id"].as_str()?;
    if action["action_id"] == WEB_PRESENT {
        let parameters: desktop_present::web::Parameters =
            serde_json::from_value(action["parameters"].clone()).ok()?;
        Some(parameters.key(agent_id))
    } else {
        Some(agent_id.to_owned())
    }
}
