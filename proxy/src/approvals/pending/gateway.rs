//! Pending gateway requests use the same host record and existing grant store.

use serde_json::{Value, json};
use std::collections::BTreeMap;

use super::{Authority, OptionScope, Record, annotate, digest, revision, unavailable};
use crate::{
    Runtime,
    approvals::{Result, invalid},
    audit::Event,
    policy::NetworkRequest,
};

pub(super) fn credentials_current(runtime: &Runtime, record: &Record) -> Result<bool> {
    for (name, binding) in &record.authority.credential_bindings {
        let loaded = runtime.gateway_vault.load().map_err(unavailable)?;
        let (Some(loaded), Some(guard)) = (loaded.as_ref(), &runtime.credential_guard) else {
            return Err(invalid("credential binding unavailable"));
        };
        let vault = &loaded.vault;
        let Some(snapshot) = vault.snapshot(name).map_err(unavailable)? else {
            return Ok(false);
        };
        if !vault.is_current(&snapshot).map_err(unavailable)?
            || snapshot
                .credential()
                .is_expired(time::OffsetDateTime::now_utc())
                .map_err(unavailable)?
            || guard.approval_binding(snapshot.credential()) != *binding
        {
            return Ok(false);
        }
    }
    if let Some(option) = record.option.as_deref().and_then(|id| {
        record
            .authority
            .options
            .iter()
            .find(|option| option.id == id)
    }) {
        return option_current(runtime, option);
    }
    Ok(true)
}

pub(super) fn option_current(runtime: &Runtime, option: &OptionScope) -> Result<bool> {
    if option
        .session_id
        .as_ref()
        .is_some_and(|id| id != &runtime.audit.approvals().session_id)
    {
        return Ok(false);
    }
    if super::expired_at(
        option.parameters["expires_at"].as_str(),
        time::OffsetDateTime::now_utc(),
    ) {
        return Ok(false);
    }
    if let Some(name) = option.parameters["credential"]
        .as_str()
        .filter(|name| !name.is_empty())
    {
        let loaded = runtime.gateway_vault.load().map_err(unavailable)?;
        let (Some(loaded), Some(guard)) = (loaded.as_ref(), &runtime.credential_guard) else {
            return Err(invalid("credential binding unavailable"));
        };
        let vault = &loaded.vault;
        let Some(snapshot) = vault.snapshot(name).map_err(unavailable)? else {
            return Ok(false);
        };
        return Ok(vault.is_current(&snapshot).map_err(unavailable)?
            && option.parameters["credential_binding"]
                == guard.approval_binding(snapshot.credential()));
    }
    Ok(true)
}

pub(super) fn credential_bindings(
    runtime: &Runtime,
    names: &[String],
) -> Result<(BTreeMap<String, String>, Option<String>)> {
    let mut bindings = BTreeMap::new();
    let mut expiry: Option<time::OffsetDateTime> = None;
    for name in names.iter().filter(|name| !name.is_empty()) {
        let loaded = runtime.gateway_vault.load().map_err(unavailable)?;
        let (Some(loaded), Some(guard)) = (loaded.as_ref(), &runtime.credential_guard) else {
            return Err(invalid("credential binding unavailable"));
        };
        let vault = &loaded.vault;
        vault.reload_if_changed().map_err(unavailable)?;
        let Some(snapshot) = vault.snapshot(name).map_err(unavailable)? else {
            return Err(invalid("selected credential unavailable"));
        };
        if !vault.is_current(&snapshot).map_err(unavailable)? {
            return Err(invalid("selected credential changed"));
        }
        let credential = snapshot.credential();
        bindings.insert(name.clone(), guard.approval_binding(credential));
        if let Some(expires) = credential
            .expires_at
            .as_deref()
            .filter(|value| !value.is_empty())
        {
            let expires = crate::policy::parse_expiry(expires)
                .filter(|_| crate::policy::expiry_has_offset(expires))
                .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
            expiry = Some(expiry.map_or(expires, |prior| prior.min(expires)));
        }
    }
    Ok((
        bindings,
        expiry.map(|value| {
            value
                .to_offset(time::UtcOffset::UTC)
                .format(&time::format_description::well_known::Rfc3339)
                .expect("UTC date")
        }),
    ))
}

pub async fn bind_risky(
    runtime: &std::sync::Arc<Runtime>,
    run: Option<&crate::host_runs::AgentRun>,
    event: &mut Event,
    request: NetworkRequest<'_>,
    scheme: &str,
    selection: &crate::services::CredentialSelection,
) -> Result<Option<Record>> {
    let Some(policy) = runtime
        .policy
        .as_ref()
        .filter(|policy| policy.native_controls().is_some())
    else {
        return Ok(None);
    };
    let unavailable = || crate::approvals::ApprovalError {
        kind: crate::approvals::ErrorKind::GatewayRequesterUnavailable,
        message: "requester identity unavailable".into(),
    };
    let agent = request.agent.ok_or_else(unavailable)?;
    let agent_id = policy.evidence_agent_id(agent).ok_or_else(unavailable)?;
    let path = request.path.split('?').next().unwrap_or("/");
    let mut action = json!({"kind":"gateway_route","agent":agent,"agent_id":agent_id,
        "service":selection.service,"capability":selection.capability,"credential":selection.vault_token,
        "account":selection.account,"host":request.host,"method":request.method,"path":path,
        "scheme":scheme,"port":request.port,"run":run,"binding_id":selection.binding_id,
        "irreversible":selection.risky_route.as_ref().is_some_and(|route| route.irreversible)});
    if let Some(git) = &selection.github_git {
        action["github_repository"] = git.repository.clone().into();
        action["git_operation"] = git.operation.clone().into();
    }
    action["prepared_assessment"] = super::route_challenge::assessment(runtime, policy, &action)?;
    let ttl = runtime
        .gateway_grants
        .as_ref()
        .ok_or_else(|| invalid("gateway grant store unavailable"))?
        .approval_ttl_seconds()?;
    let mut options: Vec<_> = ["once", "session", "remembered"].into_iter().map(|id| OptionScope {
        id:id.into(), effect:selection.github_git.as_ref().map_or_else(
            || format!("Allow {agent} to use {} at the exact requester-selected path {path:?} on {} with a {id} grant. The grant expires {ttl} seconds after approval. A successful response consumes once; proxy restart also ends session.", request.method, selection.service),
            |git| format!("{agent} wants to {} to {}. Allow with a {id} grant, expiring {ttl} seconds after approval. Ref discovery retains once; the successful pack response consumes it. Proxy restart ends session.", git.action(), git.repository)),
        session_id:(id == "session").then(|| runtime.audit.approvals().session_id.clone()),
        parameters:json!({"lifetime":id,"ttl_seconds":ttl,"path_match":"literal"}) }).collect();
    options.push(super::run_option("Run-bound reusable access to the canonical service, capability, binding, method and exact path. Gateway expiry and all contract checks remain. This is not payload-bound approval."));
    options.push(OptionScope { id: "delegated_once".into(), effect: "One reserved gateway route use for the current worker run. Existing response consumption/release semantics apply. This does not guarantee exactly-once external effects or bind the payload.".into(), session_id: None, parameters: Value::Null });
    let authority = Authority {
        revision: revision(policy, &action)
            .ok_or_else(|| invalid("gateway revision unavailable"))?,
        action,
        method: request.method.into(),
        scheme: scheme.into(),
        port: request.port,
        resource_digest: runtime
            .credential_guard
            .as_ref()
            .ok_or_else(|| invalid("request binding unavailable"))?
            .approval_resource(request.path),
        options,
        expires_at: None,
        credential_bindings: Default::default(),
    };
    submit(
        runtime,
        event,
        authority,
        vec![selection.vault_token.clone()],
    )
    .await
    .map(Some)
}

async fn submit(
    runtime: &std::sync::Arc<Runtime>,
    event: &mut Event,
    mut authority: Authority,
    credentials: Vec<String>,
) -> Result<Record> {
    let request_id = event
        .request_id
        .clone()
        .ok_or_else(|| invalid("traffic identity unavailable"))?;
    let runtime = runtime.clone();
    let record = tokio::task::spawn_blocking(move || {
        let (bindings, expires_at) = credential_bindings(&runtime, &credentials)?;
        authority.credential_bindings = bindings;
        authority.expires_at = expires_at;
        runtime.audit.approvals().submit(
            authority,
            &request_id,
            runtime
                .policy
                .as_ref()
                .ok_or_else(|| invalid("active policy unavailable"))?,
        )
    })
    .await
    .map_err(unavailable)??;
    annotate(event, &record);
    Ok(record)
}

pub async fn bind_agent_request(
    runtime: &std::sync::Arc<Runtime>,
    run: Option<&crate::host_runs::AgentRun>,
    event: &mut Event,
    request_id: &str,
) -> Result<Option<Record>> {
    let Some(policy) = runtime
        .policy
        .as_ref()
        .filter(|policy| policy.native_controls().is_some())
    else {
        return Ok(None);
    };
    let Some(approval) = event.approval.as_ref().filter(|approval| approval.required) else {
        return Ok(None);
    };
    if !matches!(
        approval.approval_type,
        crate::audit::ApprovalType::Service | crate::audit::ApprovalType::ContractBinding
    ) {
        return Ok(None);
    }
    let hint = approval.scope_hint.json().map_err(unavailable)?;
    let agent = event
        .agent
        .as_deref()
        .ok_or_else(|| invalid("requester identity unavailable"))?;
    let agent_id = policy
        .evidence_agent_id(agent)
        .ok_or_else(|| invalid("requester identity unavailable"))?;
    let service = hint["service"]
        .as_str()
        .ok_or_else(|| invalid("service unavailable"))?;
    let capability = hint["capability"]
        .as_str()
        .ok_or_else(|| invalid("capability unavailable"))?;
    let registry = policy
        .gateway()
        .and_then(|gateway| gateway.registry())
        .ok_or_else(|| invalid("service catalogue unavailable"))?;
    let definition = registry
        .services
        .get(service)
        .ok_or_else(|| invalid("service unavailable"))?;
    let binding = approval.approval_type == crate::audit::ApprovalType::ContractBinding;
    let mut action = json!({"kind":if binding {"contract_binding"} else {"service_authorize"},
        "agent":agent,"agent_id":agent_id,"service":service,"capability":capability,
        "host":definition.default_host});
    let scoped = !binding && hint.get("resources").is_some();
    let cap = definition
        .capabilities
        .get(capability)
        .ok_or_else(|| invalid("capability unavailable"))?;
    let endpoints = definition.endpoints_for(cap);
    if !endpoints.is_empty() {
        action["endpoints"] = json!(endpoints);
    }
    if scoped && let Some(endpoint) = endpoints.values().next() {
        let uri: hyper::Uri = endpoint.origin.parse().map_err(unavailable)?;
        action["host"] = json!(
            uri.host()
                .ok_or_else(|| invalid("service endpoint host unavailable"))?
        );
    }

    let mut credentials = Vec::new();
    let mut options = if binding {
        for key in ["template", "bindings", "grantable_operations"] {
            action[key] = hint[key].clone();
        }
        action["run"] = json!(run);
        if let Some(name) = policy.service_credential(agent, service) {
            credentials.push(name);
        }
        let authorized_caps = policy
            .gateway()
            .map(|gateway| gateway.agent_authorized_capabilities(agent, service))
            .unwrap_or_default();
        let standing_ephemeral = policy
            .gateway()
            .is_some_and(|gateway| gateway.service_entry_is_ephemeral(agent, service));
        let already_authorized = authorized_caps
            .iter()
            .any(|existing| existing == capability);
        let existing_cred = policy
            .service_credential(agent, service)
            .unwrap_or_default();
        let can_reuse_standing = !authorized_caps.is_empty()
            && !standing_ephemeral
            && (!definition.requires_credential(cap) || !existing_cred.is_empty());
        let run_opt = super::run_option(
            "Use the submitted exact contract values and selected operations only for the current worker run, while its recorded authority and definitions remain current. Service authorization, credentials, network policy and risky-route checks remain separate. Independent operator bindings remain.",
        );
        if already_authorized {
            vec![
                OptionScope {
                    id: "persistent".into(),
                    effect: format!(
                        "Save the selected contract values for {agent} on {service}/{capability} until explicitly replaced or removed. This does not authorize the service or approve risky routes."
                    ),
                    session_id: None,
                    parameters: Value::Null,
                },
                run_opt,
            ]
        } else if can_reuse_standing {
            let mut params = json!({
                "authorize_capability": true,
                "credential": existing_cred,
            });
            if !existing_cred.is_empty() {
                let (bindings, expires_at) =
                    credential_bindings(runtime, std::slice::from_ref(&existing_cred))?;
                if let Some(binding_digest) = bindings.get(&existing_cred) {
                    params["credential_binding"] = json!(binding_digest);
                }
                if let Some(expires_at) = expires_at {
                    params["expires_at"] = json!(expires_at);
                }
            }
            let kept = authorized_caps.join(", ");
            let effect = if existing_cred.is_empty() {
                format!(
                    "Save the contract binding and add {service}/{capability} for {agent} (keeping {kept}). Existing network policy and risky-route checks still apply."
                )
            } else {
                format!(
                    "Save the contract binding and add {service}/{capability} for {agent} (keeping {kept}, reusing credential {existing_cred}). Existing network policy and risky-route checks still apply."
                )
            };
            vec![
                OptionScope {
                    id: "persistent".into(),
                    effect,
                    session_id: None,
                    parameters: params,
                },
                OptionScope {
                    id: "bind_only".into(),
                    effect: format!(
                        "Save the selected contract values for {agent} on {service}/{capability} until explicitly replaced or removed without authorizing the capability."
                    ),
                    session_id: None,
                    parameters: Value::Null,
                },
                run_opt,
            ]
        } else if !definition.requires_credential(cap) {
            vec![
                OptionScope {
                    id: "persistent".into(),
                    effect: format!(
                        "Save the contract binding and authorize {agent} to use {service}/{capability} without a credential until revoked. Existing network policy and risky-route checks still apply."
                    ),
                    session_id: None,
                    parameters: json!({"authorize_capability": true, "credential": ""}),
                },
                OptionScope {
                    id: "bind_only".into(),
                    effect: format!(
                        "Save the selected contract values for {agent} on {service}/{capability} until explicitly replaced or removed without authorizing the capability."
                    ),
                    session_id: None,
                    parameters: Value::Null,
                },
                run_opt,
            ]
        } else {
            let mut opts = Vec::new();
            let loaded = runtime
                .gateway_vault
                .load_async()
                .await
                .map_err(unavailable)?;
            if let (Some(loaded), Some(guard)) = (loaded.as_ref(), &runtime.credential_guard) {
                let vault = &loaded.vault;
                vault.reload_if_changed().map_err(unavailable)?;
                for metadata in vault.metadata().map_err(unavailable)? {
                    let Some(snapshot) = vault.snapshot(&metadata.name).map_err(unavailable)?
                    else {
                        continue;
                    };
                    if !vault.is_current(&snapshot).map_err(unavailable)? {
                        return Err(invalid("credential options changed; retry the request"));
                    }
                    let credential = snapshot.credential();
                    let expires_at = credential
                        .expires_at
                        .as_deref()
                        .filter(|value| !value.is_empty())
                        .map(super::normalized_expiry);
                    opts.push(OptionScope {
                        id: format!("bind_credential:{}", metadata.name),
                        effect: format!(
                            "Save the contract binding and authorize {agent} to use {service}/{capability} with credential reference {} and account agent until revoked. Existing network policy and risky-route checks still apply.",
                            metadata.name
                        ),
                        session_id: None,
                        parameters: json!({
                            "authorize_capability": true,
                            "credential": metadata.name,
                            "credential_binding": guard.approval_binding(credential),
                            "expires_at": expires_at,
                        }),
                    });
                }
            }
            opts.sort_by(|a, b| a.id.cmp(&b.id));
            let bind_only_id = if opts.is_empty() {
                "persistent"
            } else {
                "bind_only"
            };
            opts.push(OptionScope {
                id: bind_only_id.into(),
                effect: format!(
                    "Save the selected contract values for {agent} on {service}/{capability} until explicitly replaced or removed. This does not authorize the service or approve risky routes."
                ),
                session_id: None,
                parameters: Value::Null,
            });
            opts.push(run_opt);
            opts
        }
    } else if scoped {
        Vec::new()
    } else if !definition.requires_credential(cap) {
        vec![OptionScope {
            id: "credential_free".into(),
            effect: format!(
                "Authorize {agent} to use {service}/{capability} without a credential until revoked. Existing network policy still applies."
            ),
            session_id: None,
            parameters: json!({"credential":""}),
        }]
    } else {
        let mut options = Vec::new();
        let loaded = runtime
            .gateway_vault
            .load_async()
            .await
            .map_err(unavailable)?;
        if let (Some(loaded), Some(guard)) = (loaded.as_ref(), &runtime.credential_guard) {
            let vault = &loaded.vault;
            vault.reload_if_changed().map_err(unavailable)?;
            for metadata in vault.metadata().map_err(unavailable)? {
                let Some(snapshot) = vault.snapshot(&metadata.name).map_err(unavailable)? else {
                    continue;
                };
                if !vault.is_current(&snapshot).map_err(unavailable)? {
                    return Err(invalid("credential options changed; retry the request"));
                }
                let credential = snapshot.credential();
                let expires_at = credential
                    .expires_at
                    .as_deref()
                    .filter(|value| !value.is_empty())
                    .map(super::normalized_expiry);
                options.push(OptionScope { id:format!("credential:{}", metadata.name),
                    effect:format!("Authorize {agent} to use {service}/{capability} with credential reference {} and account agent until revoked. Existing network policy still applies.", metadata.name),
                    session_id:None,parameters:json!({"credential":metadata.name,"credential_binding":guard.approval_binding(credential),"expires_at":expires_at}) });
            }
        }
        options.sort_by(|a, b| a.id.cmp(&b.id));
        options
    };
    if scoped {
        for key in ["account", "credential", "resources"] {
            action[key] = hint[key].clone();
        }
        action["run"] = json!(run);
        let name = action["credential"]
            .as_str()
            .ok_or_else(|| invalid("credential unavailable"))?
            .to_owned();
        let expires_at = if name.is_empty() {
            None
        } else {
            let (bindings, expires_at) = credential_bindings(runtime, std::slice::from_ref(&name))?;
            action["credential_binding"] = json!(bindings[&name]);
            credentials.push(name.clone());
            expires_at
        };
        let mut option = super::run_option(&format!(
            "Authorize only {agent}'s current run for {service}/{capability}, account {}, credential reference {}, resource paths {}. Existing capability routes, network policy, contract binding, risky-route approval and credential resolution still apply. No payload approval or reviewer access is granted.",
            action["account"], action["credential"], action["resources"]
        ));
        option.parameters = json!({"credential":name,"credential_binding":action["credential_binding"],"expires_at":expires_at});
        options.push(option);
    }
    if !binding && !endpoints.is_empty() {
        let destinations = endpoints
            .values()
            .map(|endpoint| endpoint.origin.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        for option in &mut options {
            option
                .effect
                .push_str(&format!(" Endpoints: {destinations}."));
        }
    }
    if let Some(endpoint) = &definition.docker
        && let Some(access) = definition
            .capabilities
            .get(capability)
            .and_then(|capability| capability.docker_access.as_ref())
    {
        let bounds = access.authority(endpoint.execution_boundary);
        for option in &mut options {
            option
                .effect
                .push_str(&format!(" Docker authority: {bounds}"));
        }
    }
    let authority = Authority {
        revision: revision(policy, &action)
            .ok_or_else(|| invalid("gateway revision unavailable"))?,
        resource_digest: digest(&action),
        action,
        method: "POST".into(),
        scheme: "http".into(),
        port: None,
        options,
        expires_at: None,
        credential_bindings: Default::default(),
    };
    event.request_id = Some(request_id.into());
    if !binding && let Some(approval) = event.approval.as_mut() {
        let mut hint = approval.scope_hint.json().map_err(unavailable)?;
        hint["proposed_lifetime"] = json!(if scoped { "worker_run" } else { "persistent" });
        approval.scope_hint = hint.into();
    }
    submit(runtime, event, authority, credentials)
        .await
        .map(Some)
}
