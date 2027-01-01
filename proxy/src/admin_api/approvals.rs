//! Operator reads and decisions use canonical request scope.

use super::*;
use safeyolo_proxy::approvals::network_action;
use safeyolo_proxy::approvals::pending;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Resolution {
    decision: network_action::Decision,
    option: Option<String>,
    expected_selection_revision: Option<String>,
    #[serde(default)]
    expires_at: Option<String>,
    #[serde(default)]
    work_id: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectedReads {
    helper: String,
    helper_id: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Explanation {
    option: Option<String>,
}

pub(super) async fn respond<B: Body<Data = Bytes>>(
    request: Request<B>,
    path: &str,
    policy: Option<&Arc<Policy>>,
    audit: Option<&Arc<safeyolo_proxy::audit::Writer>>,
    state: Option<&safeyolo_proxy::RuntimeState>,
    service_audit: Option<ServiceAudit<'_>>,
) -> Result<Outcome, Error> {
    if let Some(path) = path.strip_suffix("/diagnostic-selection") {
        return diagnostic_selection(request, path, audit, state, service_audit).await;
    }
    if let Some(path) = path.strip_suffix("/context") {
        return context(request, path, policy, audit, state).await;
    }
    if let Some(path) = path.strip_suffix("/attention") {
        return attention(request, path, policy, audit, state).await;
    }
    let (path, explain) = path
        .strip_suffix("/explain")
        .map_or((path, false), |path| (path, true));
    let (path, share) = path
        .strip_suffix("/readers")
        .map_or((path, false), |path| (path, true));
    let Some(id) = path
        .strip_prefix("/admin/approvals/")
        .filter(|id| !id.contains('/') && safeyolo_proxy::approvals::pending::valid_id(id))
    else {
        return Ok(response(
            StatusCode::NOT_FOUND,
            json!({"error":"approval unavailable"}),
        ));
    };
    let (Some(policy), Some(writer)) = (policy, audit) else {
        return Ok(response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"approval evidence unavailable; direct policy controls remain available"}),
        ));
    };
    if explain {
        if share || request.method() != Method::POST {
            return Ok(unsupported(request.method()));
        }
        let input = match read_json(request).await? {
            ParsedBody::Value(data) => serde_json::from_value::<Explanation>(data.0.clone()).ok(),
            ParsedBody::Terminal(outcome) => return Ok(outcome),
            ParsedBody::Absent => Some(Explanation { option: None }),
        };
        let Some(input) = input else {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"supply only an offered option; explanation scope comes from the canonical approval"}),
            ));
        };
        let (policy, writer, id, state) = (
            Arc::clone(policy),
            writer.clone(),
            id.to_owned(),
            state.cloned(),
        );
        return tokio::task::spawn_blocking(move || {
            let record = match pending::lookup(&writer, &id) {
                Ok(Some(record)) => record,
                Ok(None) => return Ok(response(StatusCode::NOT_FOUND,
                    json!({"error":"canonical approval unavailable; original scope is unknown"}))),
                Err(error) => return Ok(response(StatusCode::SERVICE_UNAVAILABLE, json!({"error":error.to_string()}))),
            };
            Ok(match pending::explain(&writer, &policy, &record, state.as_ref(), input.option.as_deref()) {
                Ok(view) => response(StatusCode::OK, view),
                Err(error) => response(if error.kind == safeyolo_proxy::approvals::ErrorKind::Io { StatusCode::SERVICE_UNAVAILABLE } else { StatusCode::CONFLICT }, json!({"error":error.to_string()})),
            })
        }).await.map_err(|_| Error::Audit(safeyolo_proxy::audit::ErrorKind::Io))?;
    }
    if request.method() == Method::GET && !share {
        let (policy, writer, id, state) = (
            Arc::clone(policy),
            writer.clone(),
            id.to_owned(),
            state.cloned(),
        );
        return tokio::task::spawn_blocking(move || {
            match pending::lookup(&writer, &id) {
                Ok(Some(record)) => return Ok(match pending::inspect(&writer, &policy, &record, state.as_ref()) {
                    Ok(view) => response(StatusCode::OK, view),
                    Err(error) => response(StatusCode::SERVICE_UNAVAILABLE, json!({"error":error.to_string()})),
                }),
                Ok(None) if id.starts_with("apr-") => return Ok(response(StatusCode::NOT_FOUND, json!({"error":"approval unavailable"}))),
                Ok(None) => {},
                Err(error) => return Ok(response(StatusCode::SERVICE_UNAVAILABLE, json!({"error":error.to_string()}))),
            }
            Ok(match network_action::record(&writer, &policy, &id) {
                Ok(Some(record)) => response(StatusCode::OK, record.view(&id, true)),
                Ok(None) => response(StatusCode::NOT_FOUND, json!({"error":"approval unavailable"})),
                Err(_) => response(StatusCode::SERVICE_UNAVAILABLE, json!({"error":"approval evidence unavailable; direct policy controls remain available"})),
            })
        }).await.map_err(|_| Error::Audit(safeyolo_proxy::audit::ErrorKind::Io))?;
    }
    if request.method() != Method::POST {
        return Ok(unsupported(request.method()));
    }
    let data = match read_json(request).await? {
        ParsedBody::Value(data) => data,
        ParsedBody::Terminal(outcome) => return Ok(outcome),
        ParsedBody::Absent => {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"decision is required"}),
            ));
        }
    };
    let selected = if share {
        let Ok(input) = serde_json::from_value::<SelectedReads>(data.0.clone()) else {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"supply only helper and helper_id; selected reads come from the canonical request"}),
            ));
        };
        Some(input)
    } else {
        None
    };
    let resolution = if share {
        None
    } else {
        serde_json::from_value::<Resolution>(data.0.clone()).ok()
    };
    if !share && resolution.is_none() {
        return Ok(response(
            StatusCode::BAD_REQUEST,
            json!({"error":"supply decision: approve or reject, and an offered option when required; scope comes from the canonical approval"}),
        ));
    }
    let (Some(state), Some(owner)) = (state, service_audit) else {
        return Ok(response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"approval resolver unavailable"}),
        ));
    };
    let (state, writer, id) = (state.clone(), writer.clone(), id.to_owned());
    owner.mutation_owner.spawn_blocking(move || {
        let result = if let Some(input) = selected {
            network_action::share_reads(&state, &writer, &id, &input.helper, &input.helper_id)
        } else if let Some(input) = resolution {
            match pending::resolve_with_lifetime(&state, &writer, &id, input.decision, input.option.as_deref(), input.expected_selection_revision.as_deref(), input.expires_at.as_deref(), input.work_id.as_deref()) {
                Ok(Some(result)) => Ok(result),
                Ok(None) if id.starts_with("apr-") => Ok((404, json!({"error":"approval unavailable"}))),
                Ok(None) => Ok((404, json!({"error":"durable approval unavailable; make a new request or use explicit policy controls"}))),
                Err(error) => Ok((if error.kind == safeyolo_proxy::approvals::ErrorKind::Io {503} else {409}, json!({"error":error.to_string()}))),
            }
        } else { return Err(Error::ServiceMutation); };
        Ok(match result {
            Ok((status, value)) => response(StatusCode::from_u16(status).map_err(|_| Error::ServiceMutation)?, value),
                Err(_) => response(StatusCode::SERVICE_UNAVAILABLE, json!({"error":"resolution unavailable; read canonical outcome before retrying; direct policy controls remain available"})),
        })
    }).await?.await.map_err(|_| Error::ServiceMutation)?
}

async fn diagnostic_selection<B: Body<Data = Bytes>>(
    request: Request<B>,
    path: &str,
    audit: Option<&Arc<safeyolo_proxy::audit::Writer>>,
    state: Option<&safeyolo_proxy::RuntimeState>,
    owner: Option<ServiceAudit<'_>>,
) -> Result<Outcome, Error> {
    let Some(id) = path
        .strip_prefix("/admin/approvals/")
        .filter(|id| pending::valid_id(id))
    else {
        return Ok(response(
            StatusCode::NOT_FOUND,
            json!({"error":"approval unavailable"}),
        ));
    };
    if request.method() != Method::POST {
        return Ok(unsupported(request.method()));
    }
    let data = match read_json(request).await? {
        ParsedBody::Value(data) => data,
        ParsedBody::Terminal(result) => return Ok(result),
        ParsedBody::Absent => {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"select a narrowed diagnostic scope"}),
            ));
        }
    };
    let Ok(input) = serde_json::from_value::<pending::diagnostics::Selection>(data.0.clone())
    else {
        return Ok(response(
            StatusCode::BAD_REQUEST,
            json!({"error":"supply exact authority/selection revisions and a typed narrower diagnostic selection"}),
        ));
    };
    let (Some(writer), Some(state), Some(owner)) = (audit, state, owner) else {
        return Ok(response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"canonical approval owner unavailable"}),
        ));
    };
    let (writer, state, id) = (writer.clone(), state.clone(), id.to_owned());
    owner
        .mutation_owner
        .spawn_blocking(move || {
            Ok(
                match pending::diagnostics::narrow(&state, &writer, &id, input) {
                    Ok(view) => response(StatusCode::OK, view),
                    Err(error) => {
                        response(StatusCode::CONFLICT, json!({"error":error.to_string()}))
                    }
                },
            )
        })
        .await?
        .await
        .map_err(|_| Error::ServiceMutation)?
}

/// This endpoint claims only an interruption. It cannot decide an approval.
async fn attention<B: Body<Data = Bytes>>(
    request: Request<B>,
    path: &str,
    policy: Option<&Arc<Policy>>,
    audit: Option<&Arc<safeyolo_proxy::audit::Writer>>,
    state: Option<&safeyolo_proxy::RuntimeState>,
) -> Result<Outcome, Error> {
    if request.method() != Method::POST {
        return Ok(unsupported(request.method()));
    }
    let Some(id) = path
        .strip_prefix("/admin/approvals/")
        .filter(|id| !id.contains('/') && pending::valid_id(id))
    else {
        return Ok(response(
            StatusCode::NOT_FOUND,
            json!({"error":"approval unavailable"}),
        ));
    };
    let id = id.to_owned();
    match read_json(request).await? {
        ParsedBody::Absent => {}
        ParsedBody::Value(data) if data.0.as_object().is_some_and(|fields| fields.is_empty()) => {}
        ParsedBody::Terminal(outcome) => return Ok(outcome),
        _ => {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"attention takes no requester-selected fields"}),
            ));
        }
    }
    let (Some(policy), Some(writer)) = (policy, audit) else {
        return Ok(response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"approval state unavailable"}),
        ));
    };
    let (policy, writer, state) = (policy.clone(), writer.clone(), state.cloned());
    tokio::task::spawn_blocking(move || {
        let claim = || -> safeyolo_proxy::approvals::Result<_> {
            let Some(record) = writer.approvals().get(&id)? else {
                return Ok((false, None));
            };
            let current = pending::current_view(&writer, &policy, &record, state.as_ref())?;
            if current["status"] != "pending" {
                return Ok((false, None));
            }
            if record.attention.contains_key("operator") {
                return Ok((false, None));
            }
            let outcomes = safeyolo_proxy::approvals::outcome_port::for_state(state.as_ref());
            let notify = writer.approvals().claim_attention_with(
                &id,
                "operator",
                &policy,
                outcomes.as_ref(),
            )?;
            let record = writer.approvals().get(&id)?;
            Ok((notify, record))
        };
        Ok(match claim() {
            Ok((notify, record)) => {
                let mut value = json!({"notify":notify,"approval_id":id});
                if let Some(record) = record {
                    value["attention"] = json!(record.attention);
                    if tokio::runtime::Handle::current()
                        .block_on(
                            writer.emit_confirmed(pending::attention::event(&record, "operator")),
                        )
                        .is_err()
                    {
                        value["audit_status"] =
                            json!("unavailable; delivery claim is saved and will not be replayed");
                    }
                }
                response(StatusCode::OK, value)
            }
            Err(error) => response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error":error.to_string()}),
            ),
        })
    })
    .await
    .map_err(|_| Error::ServiceMutation)?
}

async fn context<B: Body<Data = Bytes>>(
    request: Request<B>,
    path: &str,
    policy: Option<&Arc<Policy>>,
    audit: Option<&Arc<safeyolo_proxy::audit::Writer>>,
    state: Option<&safeyolo_proxy::RuntimeState>,
) -> Result<Outcome, Error> {
    let Some(id) = path
        .strip_prefix("/admin/approvals/")
        .filter(|id| !id.contains('/') && pending::valid_id(id))
    else {
        return Ok(response(
            StatusCode::NOT_FOUND,
            json!({"error":"approval unavailable"}),
        ));
    };
    let (Some(policy), Some(writer)) = (policy, audit) else {
        return Ok(response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"approval context unavailable; ordinary decisions remain available"}),
        ));
    };
    let ask = request.method() == Method::POST;
    if !ask && request.method() != Method::GET {
        return Ok(unsupported(request.method()));
    }
    if ask {
        match read_json(request).await? {
            ParsedBody::Absent => {}
            ParsedBody::Value(data)
                if data.0.as_object().is_some_and(|fields| fields.is_empty()) => {}
            ParsedBody::Terminal(outcome) => return Ok(outcome),
            _ => {
                return Ok(response(
                    StatusCode::BAD_REQUEST,
                    json!({"error":"context question and recipient come from the canonical approval; send an empty object"}),
                ));
            }
        }
    }
    let (writer, policy, state, id) = (
        writer.clone(),
        Arc::clone(policy),
        state.cloned(),
        id.to_owned(),
    );
    let work_writer = writer.clone();
    let work_policy = policy.clone();
    let work_state = state.clone();
    let prepared = tokio::task::spawn_blocking(move || {
        if ask {
            pending::context::request(&work_writer, &work_policy, work_state.as_ref(), &id)
                .map(|(record, exchange, created)| (record, Some(exchange), created))
        } else {
            pending::lookup(&work_writer, &id)?
                .map(|record| (record, None, false))
                .ok_or_else(|| safeyolo_proxy::approvals::ApprovalError {
                    kind: safeyolo_proxy::approvals::ErrorKind::Invalid,
                    message: "canonical approval unavailable".into(),
                })
        }
    })
    .await
    .map_err(|_| Error::ServiceMutation)?;
    let (record, exchange, created) = match prepared {
        Ok(value) => value,
        Err(error) => return Ok(context_error(error)),
    };
    if created {
        #[cfg(feature = "coord-runtime")]
        let delivery = {
            let coord = state.as_ref().and_then(|state| {
                state
                    .read()
                    .ok()
                    .and_then(|runtime| safeyolo_coord_runtime::try_coord_client(&runtime).cloned())
            });
            if let Some(coord) = coord {
                let question =
                    pending::context::question(&record, exchange.as_ref().expect("new exchange"));
                match tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    coord.send_approval_notice(
                        record.authority.action["agent"].as_str().unwrap_or(""),
                        record.authority.action["agent_id"].as_str().unwrap_or(""),
                        &question,
                    ),
                )
                .await
                {
                    Ok(Ok(_)) => "sent",
                    Ok(Err(error)) if !error.unknown => "unavailable",
                    _ => "unknown",
                }
            } else {
                "unavailable"
            }
        };
        #[cfg(not(feature = "coord-runtime"))]
        let delivery = "unavailable";
        let (work_writer, work_record) = (writer.clone(), record.clone());
        let context_id = exchange.as_ref().expect("new exchange").context_id.clone();
        tokio::task::spawn_blocking(move || {
            pending::context::delivery(&work_writer, &work_record, &context_id, delivery)
        })
        .await
        .map_err(|_| Error::ServiceMutation)?
        .map_err(|_| Error::ServiceMutation)?;
    }
    let (work_writer, work_record) = (writer.clone(), record.clone());
    let value = tokio::task::spawn_blocking(move || {
        pending::context::view(&work_writer, &policy, &work_record, state.as_ref())
    })
    .await
    .map_err(|_| Error::ServiceMutation)?;
    let value = match value {
        Ok(value) => value,
        Err(error) => return Ok(context_error(error)),
    };
    if ask
        && writer
            .emit_confirmed(pending::context::event(&record, &value, false))
            .await
            .is_err()
    {
        return Ok(response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"context audit unavailable; read context before retrying; approval is unchanged"}),
        ));
    }
    Ok(response(
        if created {
            StatusCode::ACCEPTED
        } else {
            StatusCode::OK
        },
        value,
    ))
}

fn context_error(error: safeyolo_proxy::approvals::ApprovalError) -> Outcome {
    response(
        if error.kind == safeyolo_proxy::approvals::ErrorKind::Io {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::CONFLICT
        },
        json!({"error":error.to_string()}),
    )
}

pub(super) async fn delegations<B: Body<Data = Bytes>>(
    request: Request<B>,
    path: &str,
    policy: Option<&Arc<Policy>>,
    state: Option<&safeyolo_proxy::RuntimeState>,
    owner: Option<ServiceAudit<'_>>,
) -> Result<Outcome, Error> {
    let (Some(policy), Some(state)) = (policy, state) else {
        return Ok(response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"native policy unavailable"}),
        ));
    };
    if request.method() == Method::GET && path == "/admin/approval-delegations" {
        let issued = policy.delegation_grants();
        let gateway = state
            .read()
            .ok()
            .and_then(|r| r.gateway_grants.clone())
            .and_then(|s| s.list_grants(time::OffsetDateTime::now_utc()).ok());
        return Ok(response(
            StatusCode::OK,
            json!({"delegations":policy.delegations().iter().map(|(name,d)| json!({"name":name,"revision":d.revision(),"active":d.current() && d.dependencies_current(policy),"delegation":d})).collect::<Vec<_>>(),"issued_access":issued,"gateway_grants":gateway}),
        ));
    }
    let Some((name, operation)) = path
        .strip_prefix("/admin/approval-delegations/")
        .and_then(|p| p.split_once('/'))
    else {
        return Ok(response(
            StatusCode::NOT_FOUND,
            json!({"error":"delegation operation unavailable"}),
        ));
    };
    if !safeyolo_proxy::host_platform::valid_agent_name(name)
        || !matches!(operation, "preview" | "apply" | "revoke")
        || request.method() != Method::POST
    {
        return Ok(response(
            StatusCode::BAD_REQUEST,
            json!({"error":"use a named delegation and preview, apply or revoke"}),
        ));
    }
    let data = match read_json(request).await? {
        ParsedBody::Value(value) => value,
        ParsedBody::Terminal(outcome) => return Ok(outcome),
        ParsedBody::Absent => {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                json!({"error":"proposal is required"}),
            ));
        }
    };
    let (name, operation, state) = (name.to_owned(), operation.to_owned(), state.clone());
    let Some(owner) = owner else {
        return Ok(response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"mutation owner unavailable"}),
        ));
    };
    let writer = owner.writer.clone();
    owner.mutation_owner.spawn_blocking(move || {
        let before_revision = data.0["expected_revision"].clone();
        let result=if operation=="revoke" {
            #[derive(serde::Deserialize)] #[serde(deny_unknown_fields)] struct Revoke { expected_revision:String }
            match serde_json::from_value::<Revoke>(data.0.clone()) {
                Ok(input)=>safeyolo_proxy::approvals::delegations::revoke(&state,&name,&input.expected_revision),
                Err(_)=>Err(safeyolo_proxy::approvals::invalid("supply only expected_revision")),
            }
        } else {
            match serde_json::from_value::<safeyolo_proxy::approvals::delegations::Proposal>(data.0.clone()) {
                Ok(input) => safeyolo_proxy::operator_actions::config_path(&state).map_err(|error| safeyolo_proxy::approvals::invalid(error.to_string())).and_then(|config| tokio::runtime::Handle::current().block_on(safeyolo_proxy::host_platform::in_config(config, async {
                    // This explicit preview compares the document to be edited.
                    // Ordinary approval reads use the published policy.
                    let saved_policy = safeyolo_proxy::peer_support::current_policy(&state).map_err(|_| safeyolo_proxy::approvals::invalid("saved policy unavailable for delegation preview"))?;
                    let mut view = safeyolo_proxy::approvals::delegations::preview(&saved_policy, &name, &input, &state)?;
                    #[cfg(feature = "coord-runtime")]
                    {
                        let prepared = serde_json::from_value(view["after"].clone()).map_err(|_| safeyolo_proxy::approvals::invalid("prepared delegation unavailable"))?;
                        let report = safeyolo_coord_runtime::peer_support::authority::delegation_report(&state, &input.authority, &name, &prepared).await
                            .map_err(|error| safeyolo_proxy::approvals::invalid(error.to_string()))?;
                        if operation == "apply" {
                            if !safeyolo_proxy::peer_support::authority::acknowledged(&input.authority, &report) {
                                let before = saved_policy.delegations().get(&name).cloned();
                                let record = safeyolo_proxy::decision_assessment::assess_approval_delegation_preview(
                                    &saved_policy,
                                    &name,
                                    before.as_ref(),
                                    &prepared,
                                    &report,
                                    &view["acknowledgment"],
                                );
                                safeyolo_proxy::peer_support::authority::attach(&mut view, &input.authority, report);
                                view["decision_record"] = json!(record);
                                view["error"] = json!("authority evidence changed or was not acknowledged; inspect and acknowledge this refreshed preview");
                                return Ok(view);
                            }
                            safeyolo_proxy::approvals::delegations::apply(&state, &name, input, &report)
                        } else {
                            let before = saved_policy.delegations().get(&name).cloned();
                            let record = safeyolo_proxy::decision_assessment::assess_approval_delegation_preview(
                                &saved_policy,
                                &name,
                                before.as_ref(),
                                &prepared,
                                &report,
                                &view["acknowledgment"],
                            );
                            safeyolo_proxy::peer_support::authority::attach(&mut view, &input.authority, report);
                            view["decision_record"] = json!(record);
                            Ok(view)
                        }
                    }
                    #[cfg(not(feature = "coord-runtime"))]
                    {
                        let _ = (&mut view, input, &operation);
                        Err(safeyolo_proxy::approvals::invalid("coord runtime unavailable"))
                    }
                }))),
                Err(_)=>Err(safeyolo_proxy::approvals::invalid("invalid delegation proposal; unknown fields and unsupported bounds are rejected")),
            }
        };
        Ok(match result { Ok(mut value)=>{
            if value.get("error").is_none() {
                let mut event=safeyolo_proxy::audit::Event::new(if operation == "preview" {"admin.approval_authority_preview"} else {"admin.approval_delegation_changed"},safeyolo_proxy::audit::Kind::Admin,safeyolo_proxy::audit::Severity::High,format!("Approval delegation {name} {operation}"));
                event.details=json!({"delegation":name,"operation":operation,"before_revision":before_revision,"revision":value["revision"],"considered_report":value["authority"]["considered"],"authority_recheck":value["authority_recheck"]}).into();
                if tokio::runtime::Handle::current().block_on(writer.emit_confirmed(event)).is_err() {
                    value["audit_status"]=json!(if operation == "preview" { "authority preview audit unavailable" } else { "unavailable; the delegation change is saved. Inspect current state before retrying." });
                }
            }
            response(if value.get("error").is_some() {StatusCode::CONFLICT} else {StatusCode::OK},value)
        },Err(e)=>response(StatusCode::CONFLICT,json!({"error":e.to_string()})) })
    }).await?.await.map_err(|_| Error::ServiceMutation)?
}
