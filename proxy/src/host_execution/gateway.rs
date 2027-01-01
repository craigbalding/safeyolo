//! Trusted issuer for the local Service Gateway host capability. The existing
//! policy carries bindings; the vault holds signing keys; the target owns jobs.
use super::*;
use crate::{Runtime, RuntimeState, approvals::pending, host_runs::AgentRun};
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::sync::Arc;

mod transport;

pub use safeyolo_proxy::host_execution::gateway::{
    Binding, Endpoint, approval_revision, assess, binding, bindings, literal, refused,
    tls_configuration,
};

#[doc(hidden)]
pub trait BindingRequest {
    fn request(&self, principal: Principal, input: &Input) -> Result<Request, Refusal>;
}

impl BindingRequest for Binding {
    fn request(&self, principal: Principal, input: &Input) -> Result<Request, Refusal> {
        let issuer = &self.target.issuers[&self.issuer_id];
        // A stable expiry is part of operation identity. Repeating identical
        // client input must not acquire a new signed request after a lost reply.
        let expires_at = issuer
            .authority
            .valid_until
            .min(
                issuer
                    .authority
                    .observed_at
                    .saturating_add(self.target.max_authority_age_seconds),
            )
            .min(self.grant()?.expires_at);
        let mut action = input.action.clone();
        if let Action::Adopt {
            operation_id,
            operation,
            base_package_sha256,
            package_sha256,
            observed_at,
        } = &mut action
        {
            if *base_package_sha256 != revision(&self.target.package) {
                return Err(refused(
                    RefusalCode::Stale,
                    "code proposal has another base package; inspect the original adoption before preparing again",
                ));
            }
            let next = revision(&self.target.revised_package(operation_id, operation)?);
            if !package_sha256.is_empty() && *package_sha256 != next {
                return Err(refused(
                    RefusalCode::Stale,
                    "code proposal's resulting package differs from the trusted issuer",
                ));
            }
            *package_sha256 = next;
            *observed_at = issuer.authority.observed_at;
        }
        // A recovery read must work after a target commit even when the
        // issuer still has its old package. Carry trusted authority pins;
        // discovery's exact-package check deliberately refuses that split.
        let expected = if input.expected.is_none() && matches!(action, Action::Adoption { .. }) {
            Some(
                self.target
                    .request_revisions(&self.issuer_id, &self.grant_id, &action)?,
            )
        } else {
            input.expected.clone()
        };
        Ok(Request {
            version: VERSION.into(),
            required_features: FEATURES.iter().map(|s| s.to_string()).collect(),
            request_id: input.request_id.clone(),
            target_id: self.target.target_id.clone(),
            issuer_id: self.issuer_id.clone(),
            grant_id: self.grant_id.clone(),
            principal,
            expires_at,
            expected,
            action,
            untrusted_rationale: input.untrusted_rationale.clone(),
            work_link_sha256: input
                .work_link
                .as_ref()
                .filter(|_| matches!(input.action, Action::Invoke { .. }))
                .map(revision),
        })
    }
}

pub async fn resume(state: &RuntimeState, run: &AgentRun, name: &str) -> Result<Value, Error> {
    let runtime = state
        .read()
        .map_err(|_| "host runtime unavailable")?
        .clone();
    let before = binding(
        runtime.policy.as_ref().ok_or("host policy unavailable")?,
        name,
    )?;
    before.eligible_run(&runtime, run)?;
    if !before.resume_task {
        return Err("this binding has no operator-adopted task continuation".into());
    }
    let loaded = runtime
        .load_gateway_vault_async()
        .await?
        .ok_or("host task credential store unavailable")?;
    loaded.vault().reload_if_changed()?;
    let snapshot = loaded
        .vault()
        .snapshot(&before.credential)?
        .ok_or("retained host task unavailable")?;
    if snapshot
        .credential()
        .is_expired(time::OffsetDateTime::now_utc())?
    {
        return Err(format!("host task credential expired; on the issuing host use credentials refresh-host-task {name} within its current adopted grant, then resume this binding").into());
    }
    let saved = super::setup::read_key(snapshot.credential())?;
    crate::resume_host_task(state, |runtime| {
        let policy = runtime.policy.as_ref().ok_or("host policy unavailable")?;
        let binding = binding(policy, name)?;
        let principal = binding.eligible_run(runtime, run)?;
        // The original enrolment remains a dated receipt. An explicit owner
        // refresh may replace credential expiry under a later adopted grant.
        // Current grant and credential expiry were both checked above.
        super::setup::owner_identity(&saved.request, runtime, run)?;
        if !loaded.vault().is_current(&snapshot)? {
            return Err("host task credential changed; inspect the selected setup".into());
        }
        if revision(&binding) != revision(&before)
            || saved.request.target_id != binding.target.target_id
            || saved.request.issuer_id != binding.issuer_id
            || saved.request.task_revision != binding.task_revision
            || revision(&saved.task_document) != binding.task_revision
            || saved.request.principal.task_id != principal.task_id
        {
            return Err("retained host task or binding changed; inspect the selected setup".into());
        }
        let task_id = principal.task_id.ok_or("host task identity unavailable")?;
        if runtime
            .tasks
            .active()?
            .as_ref()
            .is_some_and(|(id, active)| {
                id != &task_id || revision(active.document()) != binding.task_revision
            })
        {
            return Err(
                "another task is active; select the intended task through its existing owner"
                    .into(),
            );
        }
        Ok((task_id, saved.task_document.clone()))
    })?;
    Ok(json!({"binding":name,"status":"task_active","run":run,"target_execution":"not_started"}))
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub request_id: String,
    pub expected: Option<AuthorityRevisions>,
    pub action: Action,
    #[serde(default)]
    pub untrusted_rationale: String,
    #[serde(default)]
    pub challenge_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_link: Option<WorkLink>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkLink {
    pub room: String,
    pub work_id: String,
    pub claim_generation: i64,
}

impl WorkLink {
    fn current(&self, conn: &mut rusqlite::Connection, agent_id: &str) -> Result<Value, Error> {
        use crate::coord_rooms::work::{self, Actor};
        let actor = Actor::Agent(agent_id);
        work::authorize(conn, &self.room, actor, true)?;
        let item = work::read(conn, &self.room, actor, &self.work_id)?;
        if item["state"] != "claimed"
            || item["claim_agent_id"] != agent_id
            || item["claim_generation"] != self.claim_generation
            || (!item["claim_expires_at"].is_null()
                && !item["claim_expires_at"].as_i64().is_some_and(|expires| {
                    i128::from(expires)
                        > time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000
                }))
        {
            return Err(refused(
                RefusalCode::Authority,
                "the Work link requires the current agent claim",
            )
            .into());
        }
        Ok(item["title"].clone())
    }

    fn result(
        &self,
        root: &std::path::Path,
        agent_id: &str,
        receipt: &Receipt,
    ) -> Result<Value, Error> {
        use crate::coord_rooms::signals;
        if receipt.principal.run.agent_id != agent_id {
            return Err(signals::SignalError(
                403,
                "the host receipt belongs to another agent".into(),
            )
            .into());
        }
        let mut conn = crate::coord_rooms::open(root)?;
        Ok(signals::host_result(
            &mut conn,
            &self.room,
            agent_id,
            &self.work_id,
            self.claim_generation,
            &receipt.job_id,
            format!(
                "Host operation {}: {}.",
                receipt.prepared.invocation.operation_id,
                serde_json::to_value(receipt.state)?
                    .as_str()
                    .unwrap_or("unknown")
            ),
        )?)
    }
}

fn action(
    runtime: &Runtime,
    name: &str,
    binding: &Binding,
    request: &Request,
    credential_binding: &str,
) -> Result<Value, Error> {
    let policy = runtime.policy.as_ref().ok_or("host policy unavailable")?;
    let operation = match &request.action {
        Action::Invoke { invocation } => invocation.operation_id.as_str(),
        _ => "",
    };
    let mut action = json!({"kind":"host_operation","agent":request.principal.run.agent,"agent_id":request.principal.run.agent_id,
        "run":request.principal.run,"service":binding.service,"capability":operation,"method":"POST","path":Verb::Invoke.path(),
        "host_binding":name,"binding_revision":revision(binding),"request":request,"credential":binding.credential,
        "credential_binding":credential_binding,"policy_revision":policy.host_gateway_revision()});
    if binding
        .target
        .package
        .operations
        .get(operation)
        .is_some_and(|op| {
            op.execution
                .broader
                .contains(&BroaderBound::LinuxOrdinaryOutbound)
        })
    {
        action["network_review"] = json!("TCP, UDP and ping · Any reachable destination");
    }
    action["control_update"] = crate::policy::checks::challenges::binding(policy, &action);
    if policy.named_checks().route_challenges.values().any(|c| {
        c.applies(&action)
            && c.steps.iter().any(|s| {
                matches!(
                    s,
                    crate::policy::checks::challenges::Step::TaskAction { .. }
                )
            })
    }) {
        let task = runtime.tasks.active()?.ok_or("approved task unavailable")?;
        let operation = &binding.target.package.operations[operation];
        let invocation = match &request.action {
            Action::Invoke { invocation } => invocation,
            _ => unreachable!(),
        };
        let mut normalized = invocation.clone();
        normalized.arguments = operation.arguments(&invocation.arguments)?;
        let history = crate::policy::checks::task_action::history(
            runtime,
            &request.principal.run,
            &request.request_id,
        )?;
        action["task_action"] = json!({
            "task":{"id":task.0,"revision":binding.task_revision,"objective":task.1.document()["metadata"]["description"]},
            "requester":request.principal,
            "action":{"kind":"host_operation","target":request.target_id,"invocation":normalized,
                "package_revision":revision(&binding.target.package)},
            "prepared":{"effects":operation.effects,"semantics":operation.semantics,"enforcement":operation.enforcement,
                "revisions":request.expected,"grant":binding.target.effective_operations(binding.grant()?).get(&invocation.operation_id)},
            "constraints":{"task_permissions":task.1.document()["permissions"],"policy_revision":policy.host_gateway_revision(),
                "binding_revision":revision(binding),"expiry":request.expires_at},
            "history":history
        });
    }
    Ok(action)
}

pub struct Reply {
    pub status: u16,
    pub value: Value,
}
impl Reply {
    fn target(response: Response) -> Self {
        let status = match &response {
            Response::Refused { refusal } => status(refusal.code),
            _ => 200,
        };
        Self {
            status,
            value: json!(response),
        }
    }
}
pub fn status(code: RefusalCode) -> u16 {
    match code {
        RefusalCode::Malformed
        | RefusalCode::Protocol
        | RefusalCode::Selector
        | RefusalCode::Arguments => 400,
        RefusalCode::Stale | RefusalCode::Conflict => 409,
        RefusalCode::Budget => 429,
        RefusalCode::Unavailable => 503,
        _ => 403,
    }
}

/// No caller-supplied issuer, target, credential, principal or lifetime enters
/// the signed protocol. All target operations pass the same owner checks.
pub async fn execute(
    state: &RuntimeState,
    run: &AgentRun,
    name: &str,
    input: Input,
) -> Result<Reply, Error> {
    let result = dispatch(state, run, name, &input).await;
    if let Err(error) = &result {
        let runtime = state
            .read()
            .map_err(|_| "host gateway unavailable")?
            .clone();
        let mut event = crate::audit::Event::new(
            "gateway.host_refused",
            crate::audit::Kind::Gateway,
            crate::audit::Severity::Low,
            "Host gateway did not dispatch this request",
        );
        event.agent = Some(run.agent.clone());
        event.request_id = Some(input.request_id.clone());
        event.details =
            json!({"host_binding":name,"run":run,"action":input.action,"expected":input.expected,
            "refusal":error.downcast_ref::<Refusal>(),"outcome":"issuer_refused_or_unavailable"})
            .into();
        runtime.audit.emit_confirmed(event).await?;
    }
    result
}

async fn dispatch(
    state: &RuntimeState,
    run: &AgentRun,
    name: &str,
    input: &Input,
) -> Result<Reply, Error> {
    let runtime = state
        .read()
        .map_err(|_| "host gateway unavailable")?
        .clone();
    let policy = runtime.policy.as_ref().ok_or("host policy unavailable")?;
    let binding = binding(policy, name)?;
    let principal = binding.principal(&runtime, run)?;
    binding.permission(policy, run, &input.action)?;
    let request = binding.request(principal, input)?;
    let link_root = if input.work_link.is_some() {
        Some(
            policy
                .identity_root()
                .ok_or("Coord instance root unavailable")?,
        )
    } else {
        None
    };
    let work_title = match (&input.work_link, link_root, &request.action) {
        (Some(link), Some(root), Action::Invoke { .. }) => {
            Some(link.current(&mut crate::coord_rooms::open(root)?, &run.agent_id)?)
        }
        (Some(_), _, Action::Job { .. }) | (None, _, _) => None,
        _ => {
            return Err(refused(
                RefusalCode::Arguments,
                "work_link is available on invoke and job requests",
            )
            .into());
        }
    };
    let loaded = runtime
        .load_gateway_vault_async()
        .await?
        .ok_or("host signing credential unavailable")?;
    let vault = loaded.vault();
    vault.reload_if_changed()?;
    let credential = vault
        .snapshot(&binding.credential)?
        .ok_or("host signing credential unavailable")?;
    if !vault.is_current(&credential)?
        || credential
            .credential()
            .is_expired(time::OffsetDateTime::now_utc())?
    {
        return Err(refused(
            RefusalCode::Expired,
            "host signing credential changed or expired",
        )
        .into());
    }
    let guard = runtime
        .credential_guard()
        .as_ref()
        .ok_or("credential guard unavailable")?;
    let credential_binding = guard.approval_binding(credential.credential());
    let bytes = super::setup::signing_bytes(credential.credential())?;
    let key = Ed25519KeyPair::from_pkcs8(&bytes)
        .map_err(|_| "host signing credential is not Ed25519 PKCS#8")?;
    if STANDARD.encode(key.public_key().as_ref())
        != binding.target.issuers[&binding.issuer_id].public_keys[&binding.key_id]
    {
        return Err(refused(
            RefusalCode::Issuer,
            "vault key differs from the adopted issuer key",
        )
        .into());
    }
    let signed = SignedRequest::sign(request.clone(), binding.key_id.clone(), &key);
    let bytes = serde_json::to_vec(&signed)?;
    let authorized =
        binding
            .target
            .authenticate("POST", request.action.verb().path(), &bytes, now())?;
    if matches!(request.action, Action::Adopt { .. }) {
        let package = authorized.agent_code_package()?;
        let observed = SignedCatalogue::from_agent_request(signed.clone(), package)?;
        super::check_agent_catalogue(policy, &observed)?;
    }
    if matches!(
        request.action,
        Action::Propose { .. } | Action::Invoke { .. }
    ) {
        binding.target.prepare(&authorized, Usage::default())?;
    }
    let assessed_action = if matches!(request.action, Action::Invoke { .. }) {
        let mut action = action(&runtime, name, &binding, &request, &credential_binding)?;
        if let Some(title) = &work_title {
            action["coord_work"] = json!({"link":input.work_link,"title":title});
        }
        if let Some(reply) = admission(
            state,
            &runtime,
            action.clone(),
            input.challenge_id.as_deref(),
        )
        .await?
        {
            return Ok(reply);
        }
        Some(action)
    } else {
        None
    };
    let mut event = crate::audit::Event::new(
        "gateway.host_admission",
        crate::audit::Kind::Gateway,
        crate::audit::Severity::Low,
        "Host gateway request passed issuer admission",
    );
    event.agent = Some(run.agent.clone());
    event.request_id = Some(input.request_id.clone());
    event.details = json!({"host_binding":name,"scope":request,"binding_revision":revision(&binding),"credential_binding":credential_binding,
        "outcome":"issuer_admitted; target admission and execution remain separate"}).into();
    runtime.audit.emit_confirmed(event).await?;
    // A lost response is never retried here. The deterministic target job ID
    // and original client request ID remain available for reconciliation.
    let response = transport::send(&binding, request.action.verb(), bytes, || {
        let current = state
            .read()
            .map_err(|_| "host gateway unavailable")?
            .clone();
        let active = current.policy.as_ref().ok_or("host policy unavailable")?;
        if !Arc::ptr_eq(policy, active)
            || binding.principal(&current, run).is_err()
            || !vault.is_current(&credential)?
            || credential
                .credential()
                .is_expired(time::OffsetDateTime::now_utc())?
            || current
                .load_gateway_vault()?
                .is_none_or(|current| !current.same_identity(&loaded))
        {
            return Err(refused(
                RefusalCode::Stale,
                "host authority changed before transport admission",
            )
            .into());
        }
        if let Some(previous) = &assessed_action {
            let mut current_action =
                action(&current, name, &binding, &request, &credential_binding)?;
            if let (Some(link), Some(root)) = (&input.work_link, link_root) {
                let title = link.current(&mut crate::coord_rooms::open(root)?, &run.agent_id)?;
                current_action["coord_work"] = json!({"link":link,"title":title});
            }
            if *previous != current_action {
                return Err(refused(
                    RefusalCode::Stale,
                    "task/action history changed before dispatch; reassess this action",
                )
                .into());
            }
        }
        Ok(())
    })
    .await;
    let job_id = input.action.job_id().map(str::to_owned).unwrap_or_else(|| {
        format!(
            "job-{}",
            revision(&(
                &binding.target.target_id,
                &binding.issuer_id,
                &input.request_id
            ))
        )
    });
    match response {
        Ok(mut response) => {
            if validate_response(&binding, &request, &response).is_err() {
                let mut reply = unavailable_result(
                    &runtime,
                    name,
                    &binding,
                    input,
                    &job_id,
                    "HOST_RESPONSE_MISMATCH",
                )
                .await;
                if let Response::Discovery { discovery } = &response {
                    reply.value["expected_package_sha256"] =
                        json!(revision(&binding.target.package));
                    reply.value["observed_package_sha256"] = json!(discovery.package_sha256);
                }
                return Ok(reply);
            }
            if let Response::Discovery { discovery } = &mut response {
                let grant = binding.grant()?;
                discovery.operations.retain(|op| {
                    grant.operations.contains_key(&op.operation_id)
                        || grant
                            .families
                            .iter()
                            .any(|family| family.contains(&op.operation_id, &op.definition))
                });
                if let Some(catalogue) = &mut discovery.catalogue {
                    catalogue.discovered.retain(|id, op| {
                        grant.operations.contains_key(id)
                            || grant.families.iter().any(|family| family.contains(id, op))
                    });
                    catalogue.changes.retain(|id, _| {
                        discovery.operations.iter().any(|op| op.operation_id == *id)
                            || catalogue.discovered.contains_key(id)
                    });
                }
            }
            if let Response::Adoption { original, .. } = &response {
                let Action::Adopt {
                    operation_id,
                    operation,
                    base_package_sha256,
                    package_sha256,
                    ..
                } = &original.request.action
                else {
                    return Err(refused(
                        RefusalCode::Protocol,
                        "target adoption has no code request",
                    )
                    .into());
                };
                if revision(&binding.target.package) != *package_sha256 {
                    if revision(&binding.target.package) != *base_package_sha256 {
                        return Ok(Reply {
                            status: 409,
                            value: json!({"error":"HOST_ADOPTION_BASE_CHANGED","target_result":response,
                            "next_action":"The target retained this adoption, but the issuer has another base package. Reconcile the original target and issuer catalogue before another revision; no program was invoked."}),
                        });
                    }
                    let package = binding.target.revised_package(operation_id, operation)?;
                    let observed = SignedCatalogue::from_agent_request(*original.clone(), package)?;
                    if let Err(error) = super::reconcile_agent_catalogue(state, &observed) {
                        return Ok(Reply {
                            status: 503,
                            value: json!({"error":"HOST_ADOPTION_ISSUER_PENDING","target_result":response,"detail":error.to_string(),
                            "next_action":"Read the original adoption through this binding to reconcile the committed target and issuer. No code was executed or request retried."}),
                        });
                    }
                }
            }
            let mut event = crate::audit::Event::new(
                "gateway.host_result",
                crate::audit::Kind::Gateway,
                crate::audit::Severity::Low,
                "Host target returned a protocol result",
            );
            event.agent = Some(run.agent.clone());
            event.request_id = Some(input.request_id.clone());
            // Output bytes stay in the target's bounded output owner.
            event.details = json!({"host_binding":name,"run":run,"target_id":binding.target.target_id,"result":match &response {
                Response::Output { job_id, revision, sha256, .. } => json!({"kind":"output","job_id":job_id,"revision":revision,"sha256":sha256}),
                Response::File { job_id, revision, path, file_revision, chunk_sha256, .. } => json!({"kind":"file","job_id":job_id,"revision":revision,"path":path,"file_revision":file_revision,"chunk_sha256":chunk_sha256}),
                _ => json!(response)
            }}).into();
            if runtime.audit.emit_confirmed(event).await.is_err() {
                return Ok(Reply {
                    status: 503,
                    value: json!({"error":"HOST_RESULT_AUDIT_UNAVAILABLE","request_id":input.request_id,
                    "host_binding":name,"target_result":response,"next_action":"Inspect the retained target receipt before retrying; the target has already replied."}),
                });
            }
            let delivery = match (&input.work_link, link_root, &response) {
                (Some(link), Some(root), Response::Job { receipt }) if receipt.state.terminal() => {
                    let digest = revision(link);
                    if receipt.prepared.work_link_sha256.as_deref() != Some(digest.as_str()) {
                        Some(json!({"status":"different_work_link"}))
                    } else {
                        Some(match link.result(root, &run.agent_id, receipt) {
                            Ok(value) => {
                                json!({"status":"posted","signal_id":value["signal"]["signal_id"]})
                            }
                            Err(error) => {
                                let status = match error
                                    .downcast_ref::<crate::coord_rooms::signals::SignalError>()
                                    .map(|error| error.0)
                                {
                                    Some(410) => "claim_ended",
                                    Some(409) => "conflict",
                                    Some(403 | 404) => "not_authorized",
                                    _ => "unavailable",
                                };
                                let next_action = if status == "unavailable" {
                                    "Read the retained job with its original Work link to recover delivery. The target receipt is retained."
                                } else {
                                    "Inspect the linked Work and current room access. The target receipt is retained; no new result signal was created."
                                };
                                json!({"status":status,"room":link.room,"work_id":link.work_id,"claim_generation":link.claim_generation,"next_action":next_action})
                            }
                        })
                    }
                }
                (Some(_), _, Response::Job { .. }) => Some(json!({"status":"pending"})),
                _ => None,
            };
            let mut reply = Reply::target(response);
            if let Some(delivery) = delivery {
                reply.value["coord_delivery"] = delivery;
            }
            Ok(reply)
        }
        Err(error) if error.downcast_ref::<Refusal>().is_some() => Err(error),
        Err(_) => Ok(unavailable_result(
            &runtime,
            name,
            &binding,
            input,
            &job_id,
            "HOST_RESULT_UNAVAILABLE",
        )
        .await),
    }
}

#[doc(hidden)]
pub async fn unavailable_result(
    runtime: &Runtime,
    name: &str,
    binding: &Binding,
    input: &Input,
    job_id: &str,
    code: &str,
) -> Reply {
    let uncertain = matches!(
        input.action,
        Action::Invoke { .. } | Action::Cancel { .. } | Action::Adopt { .. }
    );
    let outcome = if uncertain {
        "uncertain"
    } else {
        "unavailable"
    };
    let next_action = if matches!(input.action, Action::Adopt { .. } | Action::Adoption { .. }) {
        "Read the original adoption through this binding using original_adoption_request_id. The target may have committed code; no task program was invoked. Reconcile the target and issuer before preparing another revision."
    } else if uncertain {
        "Inspect the original job through this binding before retrying. Do not change the operation ID or replay a mutation whose effect is unknown."
    } else if code == "HOST_RESPONSE_MISMATCH" && matches!(input.action, Action::Discover) {
        "Compare expected_package_sha256 and observed_package_sha256 with the target and gateway owners; adopt a compatible package snapshot, then rediscover. No invocation was retried."
    } else {
        "Inspect the selected target connection and active revisions, then repeat this read or proposal when ready. No invocation was sent by this request."
    };
    let mut value = json!({"error":code,"execution_outcome":outcome,"request_id":input.request_id,
        "host_binding":name,"target_id":binding.target.target_id,"next_action":next_action});
    if let Action::Adopt { .. } = &input.action {
        value["original_adoption_request_id"] = json!(input.request_id);
    } else if let Action::Adoption { request_id } = &input.action {
        value["original_adoption_request_id"] = json!(request_id);
    } else if uncertain {
        value["possible_job_id"] = json!(job_id);
    } else if let Some(job_id) = input.action.job_id() {
        value["job_id"] = json!(job_id);
    }
    let mut event = crate::audit::Event::new(
        "gateway.host_result_unavailable",
        crate::audit::Kind::Gateway,
        crate::audit::Severity::High,
        "Host target reply unavailable or mismatched",
    );
    event.agent = Some(
        binding
            .grant()
            .expect("validated binding")
            .principal
            .run
            .agent
            .clone(),
    );
    event.request_id = Some(input.request_id.clone());
    event.details = json!({"host_binding":name,"target_id":binding.target.target_id,
        "possible_job_id":matches!(input.action, Action::Invoke { .. } | Action::Cancel { .. }).then_some(job_id),
        "original_adoption_request_id":value.get("original_adoption_request_id"),"reason":code,"execution_outcome":outcome})
    .into();
    let _ = runtime.audit.emit_confirmed(event).await;
    Reply { status: 503, value }
}

#[doc(hidden)]
pub fn validate_response(
    binding: &Binding,
    request: &Request,
    response: &Response,
) -> Result<(), Refusal> {
    let valid = match (response, &request.action) {
        (
            Response::Adoption {
                original,
                package_sha256,
                operation_sha256,
            },
            Action::Adopt { .. } | Action::Adoption { .. },
        ) => {
            let Action::Adopt {
                operation_id,
                operation,
                package_sha256: signed_package,
                ..
            } = &original.request.action
            else {
                return Err(refused(
                    RefusalCode::Protocol,
                    "target adoption has no code request",
                ));
            };
            original.request.target_id == request.target_id
                && original.request.issuer_id == request.issuer_id
                && original.request.grant_id == request.grant_id
                && binding
                    .grant()?
                    .allows_principal(&original.request.principal)
                && original.key_id == binding.key_id
                && package_sha256 == signed_package
                && *operation_sha256 == {
                    let mut package = binding.target.package.clone();
                    package
                        .operations
                        .insert(operation_id.clone(), *operation.clone());
                    package.operation_sha256(operation_id)?
                }
                && match &request.action {
                    Action::Adopt { .. } => revision(&original.request) == revision(request),
                    Action::Adoption { request_id } => original.request.request_id == *request_id,
                    _ => false,
                }
        }
        (Response::Refused { .. }, _) => true,
        (Response::Discovery { discovery }, Action::Discover) => {
            discovery.target_id == binding.target.target_id
                && discovery.package_sha256 == revision(&binding.target.package)
        }
        (Response::Proposal { prepared, .. }, Action::Propose { invocation }) => {
            prepared.invocation.operation_id == invocation.operation_id
                && prepared.invocation.resource_id == invocation.resource_id
                && prepared.invocation.operation_sha256 == invocation.operation_sha256
                && prepared.invocation.implementation_sha256 == invocation.implementation_sha256
                && prepared.invocation.arguments
                    == binding.target.package.operations[&invocation.operation_id]
                        .arguments(&invocation.arguments)?
                && prepared.file_roots
                    == binding.target.package.operations[&invocation.operation_id]
                        .execution
                        .filesystem
                        .write
                && request.expected.as_ref() == Some(&prepared.revisions)
                && prepared.valid_until == request.expires_at
        }
        (
            Response::Job { receipt },
            Action::Invoke { .. } | Action::Job { .. } | Action::Cancel { .. },
        ) => {
            receipt.target_id == request.target_id
                && receipt.issuer_id == request.issuer_id
                && receipt.grant_id == request.grant_id
                && if matches!(request.action, Action::Invoke { .. }) {
                    receipt.principal == request.principal
                } else {
                    binding.grant()?.allows_principal(&receipt.principal)
                }
                && if matches!(request.action, Action::Invoke { .. }) {
                    receipt.request_id == request.request_id
                        && receipt.prepared.work_link_sha256 == request.work_link_sha256
                        && receipt.request_sha256 == revision(request)
                } else {
                    request.action.job_id() == Some(receipt.job_id.as_str())
                }
        }
        (
            Response::Output { job_id, .. },
            Action::Output {
                job_id: expected, ..
            },
        ) => job_id == expected,
        (
            Response::File {
                job_id,
                path,
                offset,
                file_revision,
                data_base64,
                eof,
                total_bytes,
                chunk_sha256,
                ..
            },
            Action::File {
                job_id: expected,
                path: expected_path,
                offset: expected_offset,
                max_bytes,
                expected_file_revision,
            },
        ) => {
            job_id == expected
                && path == expected_path
                && offset == expected_offset
                && expected_file_revision
                    .as_ref()
                    .is_none_or(|expected| expected == file_revision)
                && STANDARD.decode(data_base64).is_ok_and(|data| {
                    data.len() as u64 <= *max_bytes
                        && offset
                            .checked_add(data.len() as u64)
                            .is_some_and(|end| end <= *total_bytes && *eof == (end == *total_bytes))
                        && ring::digest::digest(&ring::digest::SHA256, &data)
                            .as_ref()
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect::<String>()
                            == *chunk_sha256
                })
        }
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(refused(
            RefusalCode::Stale,
            "target response differs from the adopted request; inspect the original operation before retrying",
        ))
    }
}

#[doc(hidden)]
pub async fn admission(
    state: &RuntimeState,
    runtime: &Arc<Runtime>,
    action: Value,
    selected: Option<&str>,
) -> Result<Option<Reply>, Error> {
    let policy = runtime.policy.as_ref().ok_or("host policy unavailable")?;
    let effect = match action["network_review"].as_str() {
        Some(network) => format!("{network}. Allow this exact invocation."),
        None => "Permit only this exact host invocation under its current run, task, binding, target revisions and operation ID. Target authority and all hard denials still apply. Approval does not execute or retry the operation; revocation does not stop an admitted job.".into(),
    };
    let authority = pending::Authority {
        revision: approval_revision(policy, &action)
            .ok_or("host approval authority unavailable")?,
        action: action.clone(),
        method: "POST".into(),
        scheme: "local".into(),
        port: None,
        resource_digest: revision(&action),
        options: vec![pending::OptionScope {
            id: "exact".into(),
            session_id: None,
            effect,
            parameters: Value::Null,
        }],
        expires_at: Some(
            time::OffsetDateTime::from_unix_timestamp(
                action["request"]["expires_at"]
                    .as_u64()
                    .ok_or("host expiry unavailable")? as i64,
            )?
            .format(&time::format_description::well_known::Rfc3339)?,
        ),
        credential_bindings: BTreeMap::from([(
            action["credential"]
                .as_str()
                .ok_or("host credential unavailable")?
                .into(),
            action["credential_binding"]
                .as_str()
                .ok_or("host credential binding unavailable")?
                .into(),
        )]),
    };
    if let Some(id) = selected {
        let record = pending::lookup(&runtime.audit, id)?.ok_or("host challenge unavailable")?;
        if record.authority.action != action || record.authority.revision != authority.revision {
            return Err(refused(
                RefusalCode::Stale,
                "host challenge belongs to different invocation or authority",
            )
            .into());
        }
        if record.status == "approved"
            && approval_revision(policy, &record.authority.action).as_deref()
                == Some(record.authority.revision.as_str())
            && crate::policy::checks::challenges::evidence_current(policy, &record)
        {
            return Ok(None);
        }
    }
    // Use the existing action subject and adopted check runner even for a
    // route already allowed by policy. Private iteration never pages anyone.
    let authority_digest = pending::digest(&authority.material());
    let private_record = if policy.named_checks().route_challenges.values().any(|c| {
        c.applies(&action)
            && c.steps.iter().any(|s| {
                matches!(
                    s,
                    crate::policy::checks::challenges::Step::TaskAction { .. }
                )
            })
    }) {
        let store = runtime.audit.approvals().clone();
        let outcomes = runtime.approval_outcomes().clone();
        let (authority, policy) = (authority.clone(), policy.clone());
        Some(
            tokio::task::spawn_blocking(move || {
                store.submit_status_with(
                    authority,
                    &uuid::Uuid::new_v4().to_string(),
                    &policy,
                    "challenged",
                    outcomes.as_ref(),
                )
            })
            .await??,
        )
    } else {
        None
    };
    let assessment = crate::policy::checks::challenges::assess(
        &authority_digest,
        &authority.action,
        &BTreeMap::new(),
        runtime,
        state,
    )
    .await?;
    if assessment.denied {
        if let Some(record) = private_record {
            runtime
                .audit
                .approvals()
                .decide(&record.approval_id, |record| {
                    record.status = "rejected".into();
                    record.result["refusal_source"] = json!("adopted_task_action_check");
                    record.result["challenge"] = assessment.view.clone();
                    record.result["evidence"] = json!(assessment.evidence);
                    Ok(())
                })?;
        }
        return Ok(Some(Reply {
            status: 403,
            value: json!({"error":"HOST_OPERATION_REFUSED",
            "assessment":assessment.view,"next_action":"Propose a narrower or relevant action under current authority."}),
        }));
    }
    if assessment.ready {
        if let Some(record) = private_record {
            runtime
                .audit
                .approvals()
                .decide(&record.approval_id, |record| {
                    record.result["challenge"] = assessment.view.clone();
                    record.result["evidence"] = json!(assessment.evidence);
                    // A passed optional check needs no permission exception.
                    record.status = "completed".into();
                    Ok(())
                })?;
        }
        return Ok(None);
    }
    let store = runtime.audit.approvals().clone();
    let outcomes = runtime.approval_outcomes().clone();
    let policy_owned = policy.clone();
    // The client operation ID belongs to the target ledger; the private
    // challenge uses a distinct host-owned request ID in the approval owner.
    let request_id = uuid::Uuid::new_v4().to_string();
    let record = if let Some(record) = private_record {
        record
    } else {
        tokio::task::spawn_blocking(move || {
            store.submit_status_with(
                authority,
                &request_id,
                &policy_owned,
                "challenged",
                outcomes.as_ref(),
            )
        })
        .await??
    };
    Ok(Some(Reply {
        status: 428,
        value: json!({"error":"HOST_OPERATION_CHALLENGE","challenge_id":record.approval_id,"status":record.current_status_with(policy, runtime.approval_outcomes().as_ref())?,
        "assessment":assessment.view,"scope":record.authority,"reconsideration":"Abandon or revise this operation privately. Explain the task, source and alternatives before explicit eligible escalation.",
        "escalate":format!("/gateway/challenges/{}/escalate",record.approval_id)}),
    }))
}
