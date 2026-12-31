//! Delegated support core types and policy checks. Runtime handlers,
//! diagnostics, audit delivery, grants, and remote collection live in
//! `safeyolo-coord-runtime`.

pub mod authority;
#[path = "peer_support/operations_core.rs"]
pub mod operations;
pub mod events {
    use std::path::Path;

    use crate::Error;

    pub fn instance(root: &Path) -> Result<String, Error> {
        let instance = std::fs::read_to_string(root.join("data/instance_id"))?;
        let instance = instance.trim();
        if instance.is_empty() {
            return Err("owning instance identity missing".into());
        }
        Ok(instance.into())
    }
}

use crate::{Error, policy::Policy};

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Caller {
    #[serde(flatten)]
    pub run: crate::host_runs::AgentRun,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote: Option<crate::coord_rooms::federation::RemoteAgent>,
}

impl Caller {
    pub fn local(run: &crate::host_runs::AgentRun) -> Self {
        Self {
            run: run.clone(),
            remote: None,
        }
    }
    pub fn principal(&self) -> &str {
        self.remote
            .as_ref()
            .map_or(&self.run.agent_id, |remote| &remote.principal_id)
    }
    pub fn current(&self, policy: &Policy) -> bool {
        if let Some(remote) = &self.remote {
            remote.agent_id == self.run.agent_id
                && policy.identity_root().is_some_and(|root| {
                    crate::coord_rooms::open(root).is_ok_and(|conn| {
                        crate::coord_rooms::federation::authorize(&conn, remote).is_ok()
                    })
                })
        } else {
            self.run.current(policy)
        }
    }
    pub fn matches(&self, policy: &Policy, grant: &crate::policy::support::Grant) -> bool {
        self.current(policy)
            && grant.support.agent_id == self.run.agent_id
            && support_principal(policy, grant).as_deref() == Some(self.principal())
            && match &self.remote {
                Some(remote) => grant.support_instance_id.as_deref() == Some(&remote.instance_id),
                None => grant.support_instance_id.is_none() && grant.support.name == self.run.agent,
            }
    }
}

pub fn support_principal(policy: &Policy, grant: &crate::policy::support::Grant) -> Option<String> {
    checked_support_principal(policy, grant).ok().flatten()
}

pub fn checked_support_principal(
    policy: &Policy,
    grant: &crate::policy::support::Grant,
) -> Result<Option<String>, Error> {
    if let Some(instance) = &grant.support_instance_id {
        let conn = crate::coord_rooms::open(
            policy
                .identity_root()
                .ok_or("owning identity root unavailable")?,
        )?;
        let Some(epoch) = grant.support_peer_epoch else {
            return Ok(None);
        };
        let id = crate::coord_rooms::federation::principal(instance, &grant.support.agent_id);
        let current:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM coord_federation_peers p JOIN coord_federation_agents a USING(instance_id) WHERE p.instance_id=?1 AND p.enabled=1 AND p.epoch=?2 AND a.principal_id=?3 AND a.agent_id=?4)",rusqlite::params![instance,epoch,id,grant.support.agent_id],|row|row.get(0))?;
        Ok(current.then_some(id))
    } else {
        Ok(
            (policy.evidence_agent_id(&grant.support.name)
                == Some(grant.support.agent_id.as_str()))
            .then(|| grant.support.agent_id.clone()),
        )
    }
}

/// Only explicit support diagnostics cross the API. Backend errors can contain
/// host paths or launcher output and remain with their existing host owners.
#[derive(Debug)]
pub struct Refusal {
    pub status: u16,
    pub message: &'static str,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message)
    }
}
impl std::error::Error for Refusal {}

pub fn refuse(status: u16, message: &'static str) -> Error {
    Box::new(Refusal { status, message })
}

/// Acquire active authority. Reacquire after existing waits and before disclosure.
// DOC: docs/peer-support.md
pub use crate::active_policy as current_policy;

pub fn instance_id() -> Result<String, Error> {
    crate::desktop_present::instance_id().map_err(|_| "owning instance identity unavailable".into())
}

pub fn grant_view(
    policy: &Policy,
    name: &str,
    grant: &crate::policy::support::Grant,
    instance: &str,
) -> serde_json::Value {
    use serde_json::json;
    let binding = checked_support_principal(policy, grant);
    let support_current = binding.as_ref().is_ok_and(|principal| principal.is_some());
    let current = grant.active() && grant.instance_id == instance && support_current;
    let reason = if grant.instance_id != instance {
        "different_owner"
    } else if !grant.active() {
        "expired_or_unacknowledged"
    } else if binding.is_err() {
        "support_binding_unavailable"
    } else if !support_current {
        "support_identity_or_peer_trust_changed"
    } else {
        "current"
    };
    let targets: Vec<_> = grant.targets.iter().map(|target| {
        let identity_current = policy.evidence_agent_id(&target.name) == Some(target.agent_id.as_str());
        json!({"name":target.name,"agent_id":target.agent_id,"active":current && identity_current,
            "reason":if !identity_current {"target_identity_changed_or_removed"} else {reason}})
    }).collect();
    let factory_status: Vec<_> = grant.factory_directions.iter().map(|selected| {
        let binding = crate::factory::direction_binding(&crate::host_platform::config_dir(), &selected.factory, &selected.snapshot_id, None);
        json!({"factory":selected.factory,"snapshot_id":selected.snapshot_id,"types":selected.types,
            "binding":if binding.is_ok(){"current"}else{"changed_or_unavailable"},
            "next_action":"On this owner, use configure support to review the current approved snapshot and operator-input agent before a factory direction."})
    }).collect();
    let active = if grant.diagnostics.is_some() {
        current && targets.iter().all(|target| target["active"] == true)
    } else {
        targets.iter().any(|target| target["active"] == true)
    };
    json!({"name":name,"revision":grant.revision(),"active":active,
        "status":if current && !active{"target_identity_changed_or_removed"}else{reason},"target_status":targets,"factory_status":factory_status,"grant":grant,
        "next_action":"On this owner, use configure support to inspect expiry, durable identities and current peer trust. A changed trust generation or recreated same-name identity needs deliberate reselection. Use support report for remaining authority paths; partial coverage is not no access."})
}
