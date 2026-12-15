//! Typed action requests share Agent API authentication and listener identity.

use bytes::Bytes;
use hyper::body::Body;
use serde_json::json;
use std::sync::Arc;

use super::{Outcome, Request, RequestBody, agent, response};
use crate::{audit::Writer, operator_actions, policy::Policy};

pub(super) async fn respond<B>(
    request: Request<'_>,
    policy: &Policy,
    state: Option<&crate::RuntimeState>,
    writer: Option<&Arc<Writer>>,
    body: RequestBody<'_, B>,
) -> Result<Outcome<'static>, B::Error>
where
    B: Body<Data = Bytes> + Unpin,
{
    let Some(caller) = agent(request.identity) else {
        return Ok(response(403, json!({"error":"Could not identify agent"})));
    };
    let (Some(state), Some(writer)) = (state, writer.filter(|writer| writer.approvals_enabled()))
    else {
        return Ok(response(
            503,
            json!({"error":"operator actions unavailable"}),
        ));
    };
    let path = super::route(request);
    if path == "/operator-actions" && request.method == "GET" {
        return Ok(
            match operator_actions::discover(state, policy, caller).await {
                Ok(value) => response(200, value),
                Err(_) => response(
                    503,
                    json!({"error":"operator action discovery unavailable for this requester"}),
                ),
            },
        );
    }
    if let Some(id) = path.strip_prefix("/operator-actions/") {
        if request.method != "GET" {
            return Ok(response(405, json!({"error":"Method Not Allowed"})));
        }
        if let Some((id, view)) = id.split_once('/') {
            return Ok(triage_view(request, state, writer, id, view).await);
        }
        if !crate::approvals::pending::valid_id(id) {
            return Ok(response(404, json!({"error":"action unavailable"})));
        }
        let (writer, policy, caller, id, state) = (
            writer.clone(),
            policy.clone(),
            caller.to_owned(),
            id.to_owned(),
            state.clone(),
        );
        return Ok(
            match tokio::task::spawn_blocking(move || {
                let record = match crate::approvals::pending::lookup(&writer, &id) {
                    Ok(record) => record,
                    Err(_) => return response(503, json!({"error":"action state unavailable"})),
                }
                .filter(|record| {
                    record.authority.action["kind"] == "operator_action"
                        && crate::approvals::pending::context::owner(&policy, record, &caller)
                });
                match record {
                    Some(mut record) => {
                        let view = crate::approvals::pending::current_view(
                            &writer,
                            &policy,
                            &record,
                            Some(&state),
                        );
                        match view {
                            Ok(view) => {
                                record.status =
                                    view["status"].as_str().unwrap_or("unavailable").into();
                                record.result = view["result"].clone();
                                let mut result = operator_actions::agent_view(&record);
                                result["request_history"] = view["request_history"].clone();
                                result["attention"] = view["attention"].clone();
                                if operator_actions::diagnostic_action(
                                    &record.authority.action["action_id"],
                                ) && record.status == "approved"
                                {
                                    result["grant_active"] = view["grant_active"].clone();
                                    if let Some(remaining) = view.get("remaining_calls") {
                                        result["remaining_calls"] = remaining.clone();
                                    }
                                }
                                response(200, result)
                            }
                            Err(_) => response(503, json!({"error":"action state unavailable"})),
                        }
                    }
                    None => response(404, json!({"error":"action unavailable"})),
                }
            })
            .await
            {
                Ok(value) => value,
                Err(_) => response(503, json!({"error":"action state unavailable"})),
            },
        );
    }
    if path != "/operator-actions" && path != "/desktop/present" {
        return Ok(response(404, json!({"error":"action unavailable"})));
    }
    if request.method != "POST" {
        return Ok(response(405, json!({"error":"Method Not Allowed"})));
    }
    let Some(run) = request.identity.run().filter(|run| run.current(policy)) else {
        return Ok(response(
            403,
            json!({"error":"trusted current-run requester identity required"}),
        ));
    };
    let content = match super::declarations::read_content(body).await? {
        Ok(content) => content,
        Err(error) => return Ok(super::declarations::content_error(error)),
    };
    let input = if path == "/desktop/present" {
        let parameters = if content.is_empty() {
            Ok(crate::desktop_present::Parameters::default())
        } else {
            serde_json::from_slice(&content)
        };
        match parameters {
            Ok(parameters) => operator_actions::Request {
                action_id: operator_actions::DESKTOP_PRESENT.into(),
                parameters: json!(parameters),
                reason: None,
            },
            Err(_) => {
                return Ok(response(
                    400,
                    json!({"error":"supply typed desktop parameters only"}),
                ));
            }
        }
    } else {
        match serde_json::from_slice::<operator_actions::Request>(&content) {
            Ok(input) => input,
            Err(_) => {
                return Ok(response(
                    400,
                    json!({"error":"supply action_id, typed parameters and optional untrusted reason only"}),
                ));
            }
        }
    };
    Ok(
        match operator_actions::request(
            state,
            writer,
            policy,
            caller,
            run,
            request.request_id,
            input,
        )
        .await
        {
            Ok(value) => response(
                if value["status"] == "unavailable" {
                    409
                } else {
                    202
                },
                value,
            ),
            Err(error) => response(
                if error.kind == crate::approvals::ErrorKind::Io {
                    503
                } else {
                    400
                },
                json!({"error":error.to_string()}),
            ),
        },
    )
}

async fn triage_view(
    request: Request<'_>,
    state: &crate::RuntimeState,
    writer: &Writer,
    id: &str,
    view: &str,
) -> Outcome<'static> {
    use crate::{
        audit::{Event, Kind, Severity},
        operator_actions::{
            diagnostic_lifetime::{self, Lifetime},
            host_health, host_inspect, service_triage,
        },
    };

    if !id.starts_with("apr-")
        || !crate::approvals::pending::valid_id(id)
        || !matches!(
            view,
            "status"
                | "logs"
                | "processes"
                | "listeners"
                | "capacity"
                | "contributors"
                | "process_tree"
                | "exposure"
                | "bind_check"
                | "disk_usage"
                | "disk_access"
                | "incident_counts"
                | "incident_records"
                | "incident_exits"
                | "incident_crashes"
                | "runtime_readiness"
                | "schedule"
                | "schedule_result"
                | "schedule_logs"
                | "hardware_status"
                | "instance_status"
                | "instance_events"
                | "instance_backlog"
                | "connectivity_resolve"
                | "connectivity_route"
                | "connectivity_tcp"
                | "connectivity_ping"
                | "connectivity_tls"
                | "connectivity_http"
                | "posture_account"
                | "posture_binding"
                | "posture_certificate"
                | "workload_state"
                | "workload_processes"
                | "workload_listeners"
                | "sandbox_workload_state"
                | "vm_workload_state"
                | "vm_workload_processes"
                | "vm_workload_listeners"
                | "docker_workload_state"
                | "docker_workload_processes"
        )
        || request.path_and_query.contains('?')
    {
        return response(404, json!({"error":"triage view unavailable"}));
    }
    let Some(run) = request.identity.run() else {
        return response(
            403,
            json!({"error":"trusted current-run identity required"}),
        );
    };
    let active_grant = || {
        let policy = state.read().ok()?.policy.clone()?;
        policy
            .issued_access(&run.agent, service_triage::COLLECTION)
            .into_iter()
            .find(|grant| {
                grant.approval_id == id
                    && run.current(&policy)
                    && grant.beneficiary.agent == run.agent
                    && grant.beneficiary.agent_id == run.agent_id
                    && (grant.beneficiary == *run
                        || diagnostic_lifetime::standing_action(&grant.action))
                    && grant.active(&policy)
                    && operator_actions::configuration_current(state, &grant.action)
            })
    };
    let Some(grant) = active_grant() else {
        return response(
            403,
            json!({"error":"no active service triage grant for this run"}),
        );
    };
    let health = grant.action["action_id"] == host_health::ACTION;
    let inspection = if grant.action["action_id"] == host_inspect::ACTION {
        let Ok(parameters) = host_inspect::Parameters::parse(grant.action["parameters"].clone())
        else {
            return response(503, json!({"error":"host inspection grant unavailable"}));
        };
        if !parameters.permits(view) {
            return response(404, json!({"error":"host inspection view unavailable"}));
        }
        Some(parameters)
    } else {
        None
    };
    let inspect = inspection.is_some();
    let service = if inspect {
        None
    } else if health {
        if !matches!(view, "capacity" | "contributors") {
            return response(404, json!({"error":"host health view unavailable"}));
        }
        None
    } else {
        if !matches!(view, "status" | "logs" | "processes" | "listeners") {
            return response(404, json!({"error":"service triage view unavailable"}));
        }
        let Ok(parameters) = service_triage::Parameters::parse(grant.action["parameters"].clone())
        else {
            return response(503, json!({"error":"service triage grant unavailable"}));
        };
        Some(parameters)
    };
    let Ok(lifetime) = Lifetime::parse(&grant.action["diagnostic_lifetime"]) else {
        return response(503, json!({"error":"diagnostic grant unavailable"}));
    };
    let mut remaining = None;
    if let Some(budget) = lifetime.calls() {
        let store = writer.approvals().clone();
        let mut authority = grant.action.clone();
        if authority["action_id"] == host_inspect::ACTION
            && host_inspect::deferred_target(&authority["parameters"])
        {
            // The issuer binds a disk path or hardware device only after approval.
            // Budget accounting matches the original authority, without that binding.
            authority["process_identity"] = json!(null);
        }
        let approval_id = id.to_owned();
        let option = grant.option.clone();
        let admitted = tokio::task::spawn_blocking(move || {
            let mut remaining = None;
            store.decide(&approval_id, |record| {
                if record.status == "approved"
                    && record.authority.action == authority
                    && record.option.as_deref() == Some(option.as_str())
                    && record.diagnostic_calls < budget
                {
                    record.diagnostic_calls += 1;
                    remaining = Some(budget - record.diagnostic_calls);
                }
                Ok(())
            })?;
            Ok::<_, crate::approvals::ApprovalError>(remaining)
        })
        .await;
        match admitted {
            Ok(Ok(Some(value))) => remaining = Some(value),
            Ok(Ok(None)) => {
                return response(
                    403,
                    json!({"error":"diagnostic grant unavailable or call budget exhausted"}),
                );
            }
            _ => return response(503, json!({"error":"diagnostic call budget unavailable"})),
        }
        if active_grant().as_ref() != Some(&grant) {
            return response(
                403,
                json!({"error":"diagnostic grant changed before observation"}),
            );
        }
    }
    let (observed, unit) = if let Some(parameters) = inspection {
        (
            host_inspect::observe(
                parameters,
                grant.action["process_identity"].clone(),
                view,
                state,
            )
            .await,
            None,
        )
    } else if let Some(parameters) = service {
        let observed = service_triage::observe(&parameters, view).await;
        (observed, Some(parameters.unit))
    } else {
        (host_health::observe(view).await, None)
    };
    if active_grant().as_ref() != Some(&grant) {
        return response(
            403,
            json!({"error":"service triage grant changed during observation"}),
        );
    }
    let mut event = Event::new(
        if inspect {
            "agent.host_inspection_read"
        } else if health {
            "agent.host_health_read"
        } else {
            "agent.service_triage_read"
        },
        Kind::Agent,
        Severity::Low,
        if inspect {
            "Host inspection read"
        } else if health {
            "Host health read"
        } else {
            "Host service triage read"
        },
    );
    event.agent = Some(run.agent.clone());
    event.request_id = Some(request.request_id.to_owned());
    event.details = json!({"approval_id":id,"unit":unit,"view":view,
        "remaining_calls":remaining,"outcome":if observed.is_ok() {"read"} else {"unavailable"}})
    .into();
    if writer.emit_confirmed(event).await.is_err() {
        return response(503, json!({"error":"service triage audit unavailable"}));
    }
    if active_grant().as_ref() != Some(&grant) {
        return response(
            403,
            json!({"error":"service triage grant changed during observation"}),
        );
    }
    match observed {
        Ok(value) => response(
            200,
            json!({"unit":unit,"view":view,"observation":value,
            "observed_at_unix":time::OffsetDateTime::now_utc().unix_timestamp(),
            "expires_at":grant.expires_at,"remaining_calls":remaining}),
        ),
        Err(error) => response(503, json!({"unit":unit,"view":view,"error":error})),
    }
}
