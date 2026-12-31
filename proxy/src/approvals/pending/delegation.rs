//! Delegated decisions use the canonical resolver and typed permission owners.
use super::{Record, Result, invalid};
use crate::{
    host_runs::AgentRun,
    policy::{
        Policy,
        delegation::{IssuedAccess, Reviewer},
    },
};
use serde_json::{Value, json};

pub(crate) fn authorize(
    policy: &Policy,
    record: &Record,
    reviewer: &crate::peer_support::Caller,
    name: &str,
    option: &str,
    outcomes: &dyn crate::approvals::outcome_port::ApprovalOutcomePort,
) -> Result<IssuedAccess> {
    if !reviewer.current(policy) {
        return Err(invalid("reviewer current-run identity is unavailable"));
    }
    let delegation = policy
        .delegations()
        .get(name)
        .ok_or_else(|| invalid("delegation is unavailable"))?;
    let decider = delegation
        .reviewers
        .iter()
        .find(|decider| decider.matches(policy, reviewer))
        .ok_or_else(|| invalid("reviewer is outside this deciding delegation"))?
        .clone();
    if !delegation.dependencies_current(policy) || !delegation.contains(record, option) {
        return Err(invalid(
            "this complete approval option does not fit one current delegation",
        ));
    }
    if record.authority.action["kind"] == "operator_action"
        && !outcomes
            .operator_action_configuration_revision_current(policy, &record.authority.action)?
    {
        return Err(invalid("desktop host configuration changed"));
    }
    issue(policy, record, name, Some(decider), option)
}

pub(crate) fn issue(
    policy: &Policy,
    record: &Record,
    name: &str,
    reviewer: Option<Reviewer>,
    option: &str,
) -> Result<IssuedAccess> {
    let run: AgentRun =
        serde_json::from_value(record.authority.action["run"].clone()).map_err(|_| {
            invalid("this request has no trusted current-run binding; make a new request")
        })?;
    if !run.current(policy)
        || record.authority.action["agent"] != run.agent
        || record.authority.action["agent_id"] != run.agent_id
    {
        return Err(invalid("requester current-run identity changed"));
    }
    let delegation = policy.delegations().get(name);
    let now = time::OffsetDateTime::now_utc();
    let gateway_seconds = (record.authority.action["kind"] == "gateway_route")
        .then(|| {
            record
                .authority
                .options
                .iter()
                .find_map(|o| o.parameters["ttl_seconds"].as_u64())
        })
        .flatten();
    let gateway_seconds = gateway_seconds.or_else(|| {
        (record.authority.action["kind"] == "operator_action")
            .then(|| record.authority.action["parameters"]["ttl_seconds"].as_u64())
            .flatten()
    });
    let seconds = match (delegation.and_then(|d| d.grant_seconds), gateway_seconds) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let mut expiry = seconds
        .map(|seconds| {
            now.checked_add(time::Duration::seconds(seconds as i64))
                .ok_or_else(|| invalid("grant expiry overflow"))
        })
        .transpose()?;
    for bound in [
        delegation.and_then(|d| d.expires_at.as_deref()),
        record.authority.expires_at.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        let time =
            crate::policy::parse_expiry(bound).ok_or_else(|| invalid("invalid grant expiry"))?;
        expiry = Some(expiry.map_or(time, |existing| time.min(existing)));
    }
    Ok(IssuedAccess {
        delegation: name.into(),
        delegation_revision: delegation.map(|d| d.revision()).unwrap_or_default(),
        reviewer: reviewer.unwrap_or(Reviewer {
            name: "operator".into(),
            agent_id: "operator".into(),
            instance_id: None,
            peer_epoch: None,
        }),
        beneficiary: run,
        approval_id: record.approval_id.clone(),
        policy_revision: record.authority.revision.clone(),
        action: record.authority.action.clone(),
        option: option.into(),
        expires_at: expiry.map(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .expect("UTC time")
        }),
    })
}

pub(crate) fn eligible(
    policy: &Policy,
    record: &Record,
    reviewer: &crate::peer_support::Caller,
    outcomes: &dyn crate::approvals::outcome_port::ApprovalOutcomePort,
) -> Vec<(String, String)> {
    policy
        .delegations()
        .keys()
        .flat_map(|name| {
            record.authority.options.iter().filter_map(|option| {
                authorize(policy, record, reviewer, name, &option.id, outcomes)
                    .ok()
                    .map(|_| (name.clone(), option.id.clone()))
            })
        })
        .collect()
}

pub(crate) fn list(
    writer: &crate::audit::Writer,
    policy: &Policy,
    state: &crate::RuntimeState,
    reviewer: &crate::peer_support::Caller,
) -> Result<Value> {
    let outcomes = crate::approvals::outcome_port::for_state(Some(state));
    let mut views = vec![];
    writer.approvals().for_each_stored_pending(|record| {
        let choices = eligible(policy, record, reviewer, outcomes.as_ref());
        if choices.is_empty() {
            return Ok(());
        }
        let current = super::current_view(writer, policy, record, Some(state))?;
        if current["status"] == "pending" {
            views.push(reviewer_view(
                writer,
                policy,
                record,
                state,
                reviewer,
                &choices,
                Some(&current),
                outcomes.as_ref(),
            )?);
        }
        Ok(())
    })?;
    Ok(json!({"approvals":views}))
}

/// A reviewer sees bounded canonical facts. Traffic paths, queries, headers,
/// bodies and agent prose are omitted. A desktop browser URL is an explicitly
/// validated action parameter, shown as requester-selected data.
pub(crate) fn view(
    writer: &crate::audit::Writer,
    policy: &Policy,
    record: &Record,
    state: &crate::RuntimeState,
    reviewer: &crate::peer_support::Caller,
) -> Result<Value> {
    let outcomes = crate::approvals::outcome_port::for_state(Some(state));
    let choices = eligible(policy, record, reviewer, outcomes.as_ref());
    if choices.is_empty() {
        return Err(invalid("approval unavailable"));
    }
    reviewer_view(
        writer,
        policy,
        record,
        state,
        reviewer,
        &choices,
        None,
        outcomes.as_ref(),
    )
}

#[allow(clippy::too_many_arguments)]
fn reviewer_view(
    writer: &crate::audit::Writer,
    policy: &Policy,
    record: &Record,
    state: &crate::RuntimeState,
    reviewer: &crate::peer_support::Caller,
    choices: &[(String, String)],
    current: Option<&Value>,
    outcomes: &dyn crate::approvals::outcome_port::ApprovalOutcomePort,
) -> Result<Value> {
    let option = Some(choices[0].1.as_str());
    let mut view = match current {
        Some(view) if record.authority.action["kind"] != "policy_change" => {
            super::explanation::explain_view(writer, policy, record, Some(state), option, view)?
        }
        _ => super::explain(writer, policy, record, Some(state), option)?,
    };
    // Authority may change during explanation I/O. Recheck each offered choice
    // immediately before returning its delegation-specific details.
    let choices: Vec<_>=choices.iter().map(|(name,option)| {
        let issued=authorize(policy,record,reviewer,name,option,outcomes)?;
        let mut choice = json!({"delegation":name,"delegation_revision":issued.delegation_revision,"option":option,
            "grant_expires_if_issued_now":issued.expires_at,"grant_seconds":policy.delegations()[name].grant_seconds,"worker_run":issued.beneficiary,
            "delegation_expires_at":policy.delegations()[name].expires_at});
        if issued.action["kind"] == "coord_access" {
            let delegation = &policy.delegations()[name];
            choice["room_envelopes"] = json!(delegation.scopes.iter().filter(|scope| {
                if !matches!(scope, crate::policy::delegation::Scope::CoordRoom { .. }) { return false; }
                let mut single = delegation.clone();
                single.scopes = vec![(*scope).clone()];
                single.contains(record, option)
            }).collect::<Vec<_>>());
        }
        if issued.action["kind"] == "contract_binding" {
            let delegation = &policy.delegations()[name];
            choice["binding_envelopes"] = json!(delegation.scopes.iter().enumerate().filter_map(|(index, scope)| {
                if !matches!(scope, crate::policy::delegation::Scope::ContractBinding { .. }) { return None; }
                let mut single = delegation.clone();
                single.scopes = vec![scope.clone()];
                if !single.contains(record, option) { return None; }
                let crate::policy::delegation::Scope::ContractBinding { bound_values, .. } = scope else { return None; };
                Some(json!({"scope_index":index,"bound_value_choice_indices":issued.action["bindings"].as_object().into_iter().flatten()
                    .map(|(field,value)| (field, bound_values[field].iter().position(|choice| choice == value).expect("contained value")))
                    .collect::<std::collections::BTreeMap<_,_>>() }))
            }).collect::<Vec<_>>());
        }
        Ok(choice)
    }).collect::<Result<Vec<_>>>()?;
    view["choices"] = json!(choices);
    // Explain includes all operator options; guests may select only the choices
    // returned above. Remove operator-only options from the guest projection.
    if let Some(options) = view["options"].as_array_mut() {
        options.retain(|option| {
            choices
                .iter()
                .any(|choice| option["id"] == choice["option"])
        });
    }
    Ok(view)
}

/// Persist an attempt before publication. An uncertain send is never replayed.
/// Reconnect uses the authorized canonical list, independently of attention.
pub async fn notify(runtime: &crate::Runtime, record: &Record) {
    let Some(policy) = runtime.policy.as_ref() else {
        return;
    };
    let mut reviewers = std::collections::BTreeMap::new();
    for delegation in policy.delegations().values() {
        if delegation.dependencies_current(policy)
            && record
                .authority
                .options
                .iter()
                .any(|option| delegation.contains(record, &option.id))
        {
            for reviewer in &delegation.reviewers {
                // Remote references use the same canonical result scan and
                // private attention feed. They need no local or shared room.
                if reviewer.instance_id.is_some() {
                    continue;
                }
                reviewers
                    .entry(reviewer.agent_id.clone())
                    .or_insert_with(|| {
                        (
                            reviewer.name.clone(),
                            format!("{}:{}", reviewer.agent_id, delegation.revision()),
                        )
                    });
            }
        }
    }
    for (id, (name, delivery_key)) in reviewers {
        let audit_key = format!("reviewer:{delivery_key}");
        if record.attention.contains_key(&audit_key) {
            continue;
        }
        let store = runtime.audit.approvals().clone();
        let current_policy = std::sync::Arc::clone(policy);
        let outcomes = runtime.approval_outcomes().clone();
        let (approval, recipient) = (record.approval_id.clone(), delivery_key.clone());
        let attempted = tokio::task::spawn_blocking(move || {
            let admitted = store.claim_reviewer_delivery(
                &approval,
                &recipient,
                &current_policy,
                outcomes.as_ref(),
            )?;
            let event = store
                .get(&approval)?
                .map(|current| super::attention::event(&current, &audit_key));
            Ok::<_, super::super::ApprovalError>((admitted, event))
        })
        .await;
        let Ok(Ok((admitted, event))) = attempted else {
            continue;
        };
        if let Some(event) = event {
            let _ = runtime.audit.emit_confirmed(event).await;
        }
        if !admitted {
            continue;
        }
        let body = format!(
            "SafeYolo delegated approval is pending: {}. This reference grants no authority. Use the existing MCP read_approval tool with approval_id={} or GET /approvals/{} through your own Agent API token. Select only a host-generated choice with resolve_approval. You may approve, reject or defer. The operator can still decide. Reconnect with list_approvals or GET /approvals. Do not include secrets in room messages.",
            record.approval_id, record.approval_id, record.approval_id
        );
        let delivered = runtime.coord.send_approval_notice(&name, &id, &body).await;
        let store = runtime.audit.approvals().clone();
        let approval = record.approval_id.clone();
        let status = if delivered.is_ok() {
            "published"
        } else {
            "unavailable or unknown; canonical list and operator controls remain available"
        };
        let _ = tokio::task::spawn_blocking(move || {
            store.decide(&approval, |record| {
                record.reviewer_delivery.insert(delivery_key, status.into());
                Ok(())
            })
        })
        .await;
    }
}
