//! Delegated support runtime handlers layered above
//! `safeyolo_proxy::peer_support`.

pub use safeyolo_proxy::peer_support::{
    Caller, Refusal, checked_support_principal, current_policy, grant_view, instance_id, refuse,
    support_principal,
};

#[path = "../peer_support/audit_delivery.rs"]
pub mod audit_delivery;
#[path = "../peer_support/authority/collection.rs"]
mod authority_collection;

pub mod authority {
    use super::authority_collection as collection;
    pub use safeyolo_proxy::peer_support::authority::*;

    pub use collection::{collect, metadata, remote_metadata};

    use crate::{Error, RuntimeState};
    use serde_json::json;

    /// Build the same report for support and approval previews. A missing selection
    /// explicitly means local coverage, never a fleet-wide independence claim.
    pub async fn report(
        state: &RuntimeState,
        selection: &Selection,
        name: Option<&str>,
        grant: Option<&crate::policy::support::Grant>,
        subject: Option<Principal>,
    ) -> Result<Report, Error> {
        let started = now();
        let (inventory, coverage, snapshots) = collect(state, &selection.owners).await?;
        let policy = super::current_policy(state)?;
        let instance = super::instance_id()?;
        let proposal_truncated = grant.is_some_and(|grant| {
            serde_json::to_vec(grant).is_ok_and(|bytes| bytes.len() > MAX_FACT_BYTES)
        });
        let mut proposed_facts = match (name, grant.filter(|_| !proposal_truncated)) {
            (Some(name), Some(grant)) => crate::policy::authority::support_facts(
                &policy,
                &instance,
                name,
                grant,
                super::support_principal(&policy, grant).is_some()
                    || grant.support_instance_id.is_some(),
                true,
                now(),
            ),
            _ => Vec::new(),
        };
        let proposal_truncated = proposal_truncated || proposed_facts.len() > MAX_FACTS;
        proposed_facts.truncate(MAX_FACTS);
        graph::calculate(
            inventory,
            coverage,
            snapshots,
            graph::Change {
                owner_instance_id: instance.clone(),
                replaced_source: name.map(|name| ("support_grant".into(), name.into())),
                proposed_facts,
                proposal_truncated,
                subject,
                revision: crate::approvals::pending::digest(&json!([
                    instance,
                    name,
                    grant.map(|grant| grant.revision())
                ])),
            },
            started,
        )
    }

    pub async fn delegation_report(
        state: &RuntimeState,
        selection: &Selection,
        name: &str,
        delegation: &crate::policy::delegation::Delegation,
    ) -> Result<Report, Error> {
        let started = now();
        let (inventory, coverage, snapshots) = collect(state, &selection.owners).await?;
        let policy = super::current_policy(state)?;
        let instance = super::instance_id()?;
        let beneficiaries = delegation
            .beneficiaries
            .iter()
            .map(|agent| Principal::new(&instance, &agent.agent_id))
            .collect();
        let proposal_truncated = serde_json::to_vec(delegation)?.len() > MAX_FACT_BYTES;
        let mut proposed = if proposal_truncated {
            Vec::new()
        } else {
            crate::policy::authority::delegation_facts(
                &policy,
                &instance,
                name,
                delegation,
                beneficiaries,
                true,
                now(),
            )
        };
        let proposal_truncated = proposal_truncated || proposed.len() > MAX_FACTS;
        proposed.truncate(MAX_FACTS);
        graph::calculate(
            inventory,
            coverage,
            snapshots,
            graph::Change {
                owner_instance_id: instance.clone(),
                replaced_source: Some(("approval_delegation".into(), name.into())),
                proposed_facts: proposed,
                proposal_truncated,
                subject: None,
                revision: crate::approvals::pending::digest(&json!([
                    instance,
                    name,
                    delegation.revision()
                ])),
            },
            started,
        )
    }
}
#[path = "../peer_support/diagnostics.rs"]
pub mod diagnostics;
#[path = "../peer_support/events.rs"]
pub mod events;
#[path = "../peer_support/grants.rs"]
pub mod grants;
#[path = "../peer_support/operations.rs"]
pub mod operations;
pub use operations::Request;

use crate::{Error, RuntimeState};

pub fn discover(
    state: &RuntimeState,
    run: &crate::host_runs::AgentRun,
) -> Result<serde_json::Value, Error> {
    operations::discover(state, &Caller::local(run))
}

pub fn read(
    state: &RuntimeState,
    run: &crate::host_runs::AgentRun,
    id: &str,
) -> Result<serde_json::Value, Error> {
    operations::read(state, &Caller::local(run), id)
}

pub async fn submit(
    state: &RuntimeState,
    writer: &std::sync::Arc<crate::audit::Writer>,
    run: &crate::host_runs::AgentRun,
    input: Request,
) -> Result<serde_json::Value, Error> {
    operations::submit(state, writer, &Caller::local(run), input).await
}

pub async fn remote(
    state: &RuntimeState,
    writer: &std::sync::Arc<crate::audit::Writer>,
    caller: &Caller,
    method: &str,
    path: &str,
    payload: Option<&[u8]>,
) -> Result<serde_json::Value, Error> {
    if method == "GET" && path == "/support/grants" {
        operations::discover(state, caller)
    } else if method == "GET"
        && let Some(id) = path.strip_prefix("/support/operations/")
    {
        let id = percent_encoding::percent_decode_str(id)
            .decode_utf8()
            .map_err(|_| refuse(400, "operation ID must be UTF-8"))?;
        operations::read(state, caller, &id)
    } else if method == "POST" && path == "/support/operations" {
        let input: Request = serde_json::from_slice(payload.unwrap_or_default())
            .map_err(|_| refuse(400, "invalid typed support operation"))?;
        let id = input.operation_id.clone();
        operations::submit(state, writer, caller, input).await?;
        operations::read(state, caller, &id)
    } else {
        Err(refuse(404, "support operation unavailable"))
    }
}
