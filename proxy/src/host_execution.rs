//! Gateway projections validate through the existing service-definition owner.
pub mod gateway;
pub mod setup;

pub use safeyolo_host_executor::*;
pub use safeyolo_proxy::host_execution::{
    PackageGateway, Projections, catalogue_adoptions, catalogue_registry, catalogue_statuses,
    catalogues_changed, semantics,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Automatic updates use the same save/runtime/rollback transaction as policy
/// adoption. Failed or partial activation leaves the prior source and registry.
pub(crate) fn reconcile_catalogues(state: &crate::RuntimeState) -> Result<bool, Error> {
    reconcile_catalogue_update(state, None)
}

fn observe_agent_code(
    adoption: &mut CatalogueAdoption,
    observed: &SignedCatalogue,
) -> Result<bool, Error> {
    if adoption.policy.package_name != observed.catalogue.package.name {
        return Ok(false);
    }
    if revision(&adoption.active.catalogue.package) == revision(&observed.catalogue.package) {
        return Ok(true);
    }
    if observed.agent_request.is_none()
        || adoption.observed_file.is_some()
        || observed.catalogue.previous.as_deref()
            != Some(revision(&adoption.active.catalogue.package).as_str())
    {
        return Err("agent code needs the same retained base catalogue and direct task-code observation; inspect the original adoption before another revision".into());
    }
    observed.verify(&adoption.policy, now())?;
    adoption.observed = observed.clone();
    let plan = adoption.plan(now())?;
    if plan.status.qualified.as_deref() != Some(revision(&observed.catalogue.package).as_str()) {
        return Err(plan.status.reason.into());
    }
    Ok(true)
}

pub fn check_agent_catalogue(
    policy: &crate::policy::Policy,
    observed: &SignedCatalogue,
) -> Result<(), Error> {
    let source = policy
        .native_source_text()
        .ok_or("host policy source unavailable")?;
    let document = crate::policy::parse_toml_document(source)?;
    for mut adoption in catalogue_adoptions(&document)?.into_values() {
        if observe_agent_code(&mut adoption, observed)? {
            return Ok(());
        }
    }
    Err("issuer has no adopted catalogue for this task-code revision".into())
}

pub fn reconcile_agent_catalogue(
    state: &crate::RuntimeState,
    observed: &SignedCatalogue,
) -> Result<bool, Error> {
    reconcile_catalogue_update(state, Some(observed))
}

fn reconcile_catalogue_update(
    state: &crate::RuntimeState,
    observed: Option<&SignedCatalogue>,
) -> Result<bool, Error> {
    let policy = state
        .read()
        .map_err(|_| "host catalogue runtime unavailable")?
        .policy
        .clone();
    let Some(policy) = policy else {
        return Ok(false);
    };
    let Some(source) = policy.native_source_text() else {
        return Ok(false);
    };
    let Some(adoptions) = policy.host_catalogues() else {
        return Ok(false);
    };
    // Explicit task-code updates retain the saved-edit conflict check. Automatic
    // idle reconciliation reads source only if a real adoption is pending.
    if observed.is_some() {
        let path = state
            .read()
            .map_err(|_| "host catalogue runtime unavailable")?
            .config
            .policy_file
            .clone();
        if let Some(path) = path
            && std::fs::read_to_string(path)? != source
        {
            return Err(
                "saved issuer policy changed; reload it and inspect the original target adoption"
                    .into(),
            );
        }
    }
    let mut pending = false;
    let mut found = observed.is_none();
    for mut adoption in adoptions.values().cloned() {
        if let Some(observed) = observed {
            found |= observe_agent_code(&mut adoption, observed)?;
        }
        let plan = adoption.plan(now())?;
        pending |= adoption.advance(&plan);
    }
    if !found {
        return Err("issuer code catalogue changed; inspect the retained target adoption".into());
    }
    if !pending {
        return Ok(false);
    }
    if observed.is_none() {
        let path = state
            .read()
            .map_err(|_| "host catalogue runtime unavailable")?
            .config
            .policy_file
            .clone();
        if let Some(path) = path
            && std::fs::read_to_string(path)? != source
        {
            // Consume a saved operator edit through the normal watcher first.
            return Ok(false);
        }
    }
    crate::adopt_native_policy(
        state,
        |saved, runtime, _| {
            let policy = runtime
                .policy
                .as_ref()
                .ok_or_else(|| crate::approvals::invalid("host catalogue policy unavailable"))?;
            if policy.native_source_text() != Some(saved) {
                return Err(crate::approvals::invalid(
                    "saved and active host catalogue authority differ; reload current policy before adopting",
                ));
            }
            let parsed = crate::policy::parse_toml_document(saved)
                .map_err(|e| crate::approvals::invalid(e.to_string()))?;
            let (mut document, context) = crate::policy::parse_toml_for_edit(saved)
                .map_err(|e| crate::approvals::invalid(e.to_string()))?;
            let bindings =
                gateway::bindings(&parsed).map_err(|e| crate::approvals::invalid(e.to_string()))?;
            let mut expected = BTreeMap::new();
            let mut found = observed.is_none();
            for (name, mut adoption) in catalogue_adoptions(&parsed)
                .map_err(|e| crate::approvals::invalid(e.to_string()))?
            {
                if let Some(observed) = observed {
                    found |= observe_agent_code(&mut adoption, observed)
                        .map_err(|e| crate::approvals::invalid(e.to_string()))?;
                }
                let plan = adoption
                    .plan(now())
                    .map_err(|e| crate::approvals::invalid(e.to_string()))?;
                let previous_package = revision(&adoption.active.catalogue.package);
                let package_changed = previous_package != revision(&plan.package);
                if adoption.advance(&plan) {
                    // A binding retains its target's grants, ceiling, endpoint
                    // and signing identity. Advance only the exact catalogue
                    // snapshot it already uses; another target may use the
                    // same package name with different definitions.
                    for (binding_name, binding) in &bindings {
                        if package_changed && revision(&binding.target.package) == previous_package
                        {
                            let mut binding = binding.clone();
                            binding.target.package = plan.package.clone();
                            binding.target.catalogue = Some(plan.status.clone());
                            document["host_bindings"][binding_name] = toml_edit::value(
                                serde_json::to_string(&binding)
                                    .map_err(|e| crate::approvals::invalid(e.to_string()))?,
                            );
                        }
                    }
                    document["host_catalogues"][&name] = toml_edit::value(
                        serde_json::to_string(&adoption)
                            .map_err(|e| crate::approvals::invalid(e.to_string()))?,
                    );
                    expected.insert(name, revision(&adoption.active.catalogue.package));
                }
            }
            if !found {
                return Err(crate::approvals::invalid(
                    "issuer code catalogue changed during activation; inspect the original target adoption",
                ));
            }
            let source =
                crate::policy::restore_large_toml_integers(&document.to_string(), &context);
            let path = runtime
                .config
                .policy_file
                .as_ref()
                .ok_or_else(|| crate::approvals::invalid("native policy path unavailable"))?;
            let compiled = policy
                .reload_native_source(&source, path)
                .map_err(|e| crate::approvals::invalid(e.to_string()))?;
            let registry = compiled
                .gateway()
                .and_then(|g| g.registry())
                .ok_or_else(|| {
                    crate::approvals::invalid("qualified host catalogue registry unavailable")
                })?;
            for (name, expected) in expected {
                let sources = registry
                    .source_by_service
                    .iter()
                    .filter(|(_, source)| **source == format!("host-catalogue:{name}"));
                if sources.clone().next().is_none()
                    || sources.into_iter().any(|(service, _)| {
                        registry.services[service].raw["host_catalogue_status"]["active"]
                            != expected
                    })
                {
                    return Err(crate::approvals::invalid(
                        "catalogue discovery changed during activation; candidate remains uncommitted",
                    ));
                }
            }
            Ok((source, compiled))
        },
        || Ok(()),
    )?;
    Ok(true)
}

/// Refresh only a known-stale preparation, never retry a possibly executed job.
/// The trusted issuer supplies the private key and retains current policy/run
/// checks. The authenticated target's real proposal route rechecks its current
/// grants, ceiling, arguments, required checks and assessment before signing the
/// fresh invocation. This function never sends Invoke.
pub fn refresh_preparation(
    original: &Request,
    stale: &Refusal,
    discovery: &Discovery,
    request_ids: (String, String),
    key_id: &str,
    key: &ring::signature::Ed25519KeyPair,
    mut propose: impl FnMut(SignedRequest) -> Result<Response, Refusal>,
) -> Result<SignedRequest, Refusal> {
    let (proposal_id, invocation_id) = request_ids;
    let invalid = |message: &str| Refusal {
        code: RefusalCode::Stale,
        message: message.into(),
    };
    if stale.code != RefusalCode::Stale
        || original.target_id != discovery.target_id
        || original.request_id == invocation_id
        || proposal_id == invocation_id
    {
        return Err(invalid(
            "refresh requires a known-stale preparation for this target and fresh request IDs; reconcile an uncertain job instead",
        ));
    }
    let mut invocation = match &original.action {
        Action::Propose { invocation } | Action::Invoke { invocation } => invocation.clone(),
        _ => return Err(invalid("only an invocation preparation can be refreshed")),
    };
    let operation = discovery
        .operations
        .iter()
        .find(|op| op.operation_id == invocation.operation_id && op.has_invocation_scope)
        .ok_or_else(|| invalid("operation has no current invocation authority"))?;
    invocation.operation_sha256 = operation.operation_sha256.clone();
    invocation.implementation_sha256 = operation.implementation_sha256.clone();
    invocation.expected_assessment_sha256 = None;
    let mut request = original.clone();
    request.request_id = proposal_id;
    request.expected = Some(operation.revisions.clone());
    request.action = Action::Propose { invocation };
    let prepared = match propose(SignedRequest::sign(request.clone(), key_id.into(), key))? {
        Response::Proposal { prepared, .. } => prepared,
        Response::Refused { refusal } => return Err(refusal),
        _ => {
            return Err(invalid(
                "proposal response did not contain a current preparation",
            ));
        }
    };
    let Action::Propose {
        invocation: proposed,
    } = &request.action
    else {
        unreachable!()
    };
    if prepared.invocation.operation_id != proposed.operation_id
        || prepared.invocation.resource_id != proposed.resource_id
        || prepared.invocation.operation_sha256 != operation.operation_sha256
        || prepared.invocation.implementation_sha256 != operation.implementation_sha256
        || prepared.invocation.arguments != operation.definition.arguments(&proposed.arguments)?
        || prepared.revisions != operation.revisions
        || prepared.valid_until > original.expires_at
        || prepared.valid_until > discovery.authority_valid_until
    {
        return Err(invalid(
            "proposal response differs from the selected target operation, arguments or authority",
        ));
    }
    request.request_id = invocation_id;
    request.expected = Some(prepared.revisions);
    request.action = Action::Invoke {
        invocation: prepared.invocation,
    };
    Ok(SignedRequest::sign(request, key_id.into(), key))
}
